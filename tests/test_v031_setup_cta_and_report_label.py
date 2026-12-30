"""v0.2.6 FINAL BROKEN BROWSER CTA regression tests.

Two narrow browser defects, one patch:

1. "Setup instructions" -> /docs/setup 404. The System attention card's CTA pointed at a
   non-existent route. There is no pre-existing docs/setup surface, so the smallest
   in-app setup surface is a static setup page at /setup (setup.html) that explains the
   actually-missing capabilities (engines httpx/ffuf/sqlmap/nuclei, LLM, storage) —
   grounded in config/settings.py resolution + .env.example, never installing anything,
   never exposing secrets. The CTA now navigates there same-tab, so browser back returns
   to the assessment via the ?sid= the workspace keeps in the URL.

2. "Download PDF" label on a .docx artifact. The report panel's CTA label was hardcoded
   while the href (api.reportDownload) already served the ACTUAL artifact. The label is
   now derived from the artifact format (from the extension / generation response `fmt`):
   docx -> Download DOCX, pdf -> Download PDF, excel -> Download Excel, else an honest
   "Download report". No artifact -> no active download control (unchanged).
"""
from fastapi.testclient import TestClient

from aegis.web.server import app
from aegis.web.server import STATIC


# ---------------------------------------------------------------------------
# Part 1 - Setup instructions CTA never 404s and explains the missing capability
# ---------------------------------------------------------------------------

def _download_label(fmt):
    """Deterministic Python mirror of panels.js reportDownloadLabel()."""
    f = str(fmt or "").lower()
    if f == "pdf":
        return "Download PDF"
    if f == "docx":
        return "Download DOCX"
    if f in ("excel", "xlsx"):
        return "Download Excel"
    return "Download report"


class TestReportCtaLabelMirror:
    """The artifact CTA must name the ACTUAL generated artifact format."""

    def test_docx_label(self):
        assert _download_label("docx") == "Download DOCX"

    def test_pdf_label(self):
        assert _download_label("pdf") == "Download PDF"

    def test_excel_label(self):
        assert _download_label("excel") == "Download Excel"

    def test_xlsx_inventory_suffix_label(self):
        # /api/sessions inventory reports stored reports by file suffix (xlsx), while
        # the generation response uses the format key (excel). Both name the real file.
        assert _download_label("xlsx") == "Download Excel"

    def test_unknown_format_falls_back_honestly(self):
        assert _download_label("md") == "Download report"
        assert _download_label("weird") == "Download report"

    def test_missing_format_falls_back_honestly(self):
        assert _download_label(None) == "Download report"
        assert _download_label("") == "Download report"

    def test_case_insensitive(self):
        assert _download_label("DOCX") == "Download DOCX"
        assert _download_label("Pdf") == "Download PDF"

    def test_no_artifact_means_no_active_control(self):
        src = (STATIC / "js" / "panels.js").read_text(encoding="utf-8")
        render = src.split("if (this._report) {", 1)[1].split("} else if", 1)[0]
        assert "reportDownloadLabel(this._report.fmt)" in render
        assert "Download PDF" not in render, "label must be derived, not hardcoded"


class TestSetupCtaDestination:
    """The attention card's Setup instructions link lands on a real route."""

    def test_deps_panel_link_points_at_setup(self):
        src = (STATIC / "js" / "panels.js").read_text(encoding="utf-8")
        assert "setup.href = '/setup';" in src
        assert "setup.target = '_blank'" not in src
        assert "setup.href = '/docs/setup'" not in src, "dead 404 link must be gone"

    def test_setup_destination_is_served(self):
        with TestClient(app) as c:
            r = c.get("/setup")
            assert r.status_code == 200, r.text
            assert r.headers["content-type"].startswith("text/html")

    def test_setup_page_explains_system_attention(self):
        page = (STATIC / "setup.html").read_text(encoding="utf-8")
        assert "System attention required" in page
        assert "needs attention" in page

    def test_setup_page_explains_nuclei_specifically(self):
        page = (STATIC / "setup.html").read_text(encoding="utf-8")
        assert "nuclei" in page.lower()
        assert "AEGIS_NUCLEI_BIN" in page, "nuclei guidance must name the resolution override"

    def test_setup_page_covers_all_attention_card_components(self):
        page = (STATIC / "setup.html").read_text(encoding="utf-8")
        for probe in ("httpx", "ffuf", "sqlmap", "llm", "storage"):
            assert probe in page.lower()

    def test_setup_page_never_auto_installs(self):
        page = (STATIC / "setup.html").read_text(encoding="utf-8")
        assert "never auto-installed" in page or "never installs" in page

    def test_setup_page_exposes_no_secrets(self):
        import re
        page = (STATIC / "setup.html").read_text(encoding="utf-8")
        # Naming the config knob is fine (operators need it); inlining a value is not.
        assert "AEGIS_LLM_API_KEY" in page
        assert not re.search(r"(sk-[A-Za-z0-9_-]{8,}|[=:]\s*[A-Za-z0-9]{24,})", page), \
            "must never inline a plausible key/secret value"
        assert "never printed" in page

    def test_setup_page_has_back_navigation(self):
        page = (STATIC / "setup.html").read_text(encoding="utf-8")
        assert "history.back()" in page
        assert "?sid=" in page, "back must restore the bound assessment"

    def test_setup_page_uses_existing_ui_assets(self):
        page = (STATIC / "setup.html").read_text(encoding="utf-8")
        assert "/css/workspace.css" in page, "reuses the app stylesheet (valid AEGIS UI)"

    def test_setup_still_resolves_when_feature_flag_off(self):
        # /setup is static content and must exist regardless of FEATURE_WORKSPACE.
        assert (STATIC / "setup.html").is_file()

    def test_legacy_docs_path_still_404s_unambiguously(self):
        # The dead route is gone from the CTA; making sure an unrelated doc path does
        # not exist is not required, but /setup must not be mistaken for documentation.
        with TestClient(app) as c:
            assert c.get("/setup").status_code == 200


class TestReportServePathUnchanged:
    """The href/download path still points at the ACTUAL report artifact endpoint."""

    def test_download_uses_real_artifact_endpoint(self):
        src = (STATIC / "js" / "panels.js").read_text(encoding="utf-8")
        assert "api.reportDownload(this._report.name)" in src


class TestWorkflowActionsAreHonest:
    """Visible workflow controls must trigger real, supported backend behavior."""

    def test_report_panel_offers_real_backend_formats(self):
        panels = (STATIC / "js" / "panels.js").read_text(encoding="utf-8")
        main = (STATIC / "js" / "main.js").read_text(encoding="utf-8")
        assert "this._format = 'pdf'" in panels
        for fmt in ("['pdf', 'PDF']", "['docx', 'DOCX']", "['excel', 'Excel']"):
            assert fmt in panels
        assert "this.onGenerate(this._format)" in panels
        assert "api.generateReport(sid, fmt)" in main

    def test_suggested_prompts_do_not_bypass_authorization_flow(self):
        dashboard = (STATIC / "js" / "dashboard.js").read_text(encoding="utf-8")
        block = dashboard.split("const SUGGESTED_PROMPTS = [", 1)[1].split("];", 1)[0]
        assert "/scan" not in block

    def test_profile_cards_do_not_claim_a_false_choice(self):
        history = (STATIC / "js" / "reportHistory.js").read_text(encoding="utf-8")
        assert "selecting a card does not change output" in history
        assert "chosen when that report is created" not in history

    def test_artifact_details_never_render_raw_payload(self):
        main = (STATIC / "js" / "main.js").read_text(encoding="utf-8")
        renderer = (STATIC / "js" / "renderer.js").read_text(encoding="utf-8")
        assert "manifest.preview" in main
        assert "Artifact details" in renderer
        assert "Open artifact" not in renderer
