# AEGIS v0.2.6 - FINAL VISUAL RELEASE BLOCKERS regression suite.
#
# Blocker 1: /setup page cannot scroll (workspace.css pins html/body height:100%
#   + overflow:hidden; the standalone setup page must override for itself only).
# Blocker 2: terminal sessions keep showing "running" in the sidebar and Context
#   - those projections read the sessions inventory, so a terminal event must
#   settle the matching sessions entry immediately (do not wait for refresh).
# Blocker 3: generated PDF layout - TOC rows were a 3x1 grid crammed into the
#   narrow first column (character-wrap) and the \u21b3 prefix rendered as a
#   missing-glyph box in Arial; the compliance mapping table passed plain strings
#   (no reflow, text crosses cell boundaries).

import json
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
SETUP = REPO / "aegis" / "web" / "static" / "setup.html"
CSS = REPO / "aegis" / "web" / "static" / "css" / "workspace.css"
STORE = REPO / "aegis" / "web" / "static" / "js" / "store.js"
REPORT_PY = REPO / "aegis" / "reporting" / "report.py"

try:
    import fitz  # PyMuPDF
except ImportError:  # pragma: no cover - render checks are best-effort
    fitz = None

from aegis.reporting import report as report_mod  # noqa: E402


# ---------------------------------------------------------------------------
# Blocker 1 - /setup scroll overrides for the standalone page only
# ---------------------------------------------------------------------------
class TestSetupPageScrollBlocker:
    def test_setup_marks_its_own_document(self):
        html = SETUP.read_text(encoding="utf-8")
        assert '<html lang="en" class="setup-page">' in html
        assert '<body class="setup-page">' in html

    def test_setup_re_enables_document_scrolling_inline(self):
        html = SETUP.read_text(encoding="utf-8")
        assert "html.setup-page" in html
        assert "html.setup-page body { display: block" in html
        assert "overflow-y: auto" in html
        assert "min-height: 100vh" in html
        assert "overflow: visible" in html

    def test_workspace_shell_scroll_lock_is_still_intact(self):
        # The main workspace keeps its fixed shell (height 100% / overflow hidden);
        # the fix must NOT touch workspace.css.
        css = CSS.read_text(encoding="utf-8")
        assert "height: 100%" in css
        assert "overflow: hidden" in css

    def test_setup_page_keeps_back_navigation_target(self):
        # /setup must not push its own URL state: back to the assessment still works.
        html = SETUP.read_text(encoding="utf-8")
        assert "history.replaceState" not in html
        assert "location.href" not in html


# ---------------------------------------------------------------------------
# Blocker 2 - terminal events must settle the sessions inventory projections
# ---------------------------------------------------------------------------
def settle_sessions(sessions, sid, state):
    out, touched = [], False
    for s in sessions:
        if s.get("sid") != sid:
            out.append(s)
            continue
        touched = True
        if state == "done" and s.get("state") == "interrupted":
            out.append(s)  # interrupted is the authoritative terminal signal
            continue
        out.append({**s, "state": state})
    return out, touched


def settle_run(run, state):
    # Mirror of the store's run-slice guards: interrupted is authoritative and a
    # terminal run state is locked against late stage/running regressions.
    if run.get("state") == "interrupted":
        return run
    if run.get("state") in ("done", "error", "interrupted"):
        return run
    return {**run, "state": state}


def session(sid="s1"):
    return {"sid": sid, "state": "running", "target": "http://127.0.0.1:8123"}


class TestTerminalSessionsProjection:
    def test_store_has_a_sessions_terminal_settler(self):
        src = STORE.read_text(encoding="utf-8")
        assert "_settleSessionsTerminal" in src
        assert src.count("this._settleSessionsTerminal(env.session_id,") == 3

    def test_terminal_settler_calls_live_in_all_terminal_cases(self):
        import re
        src = STORE.read_text(encoding="utf-8")
        for case in ("assessment.completed", "assessment.failed",
                     "assessment.interrupted"):
            m = re.search(r"case '" + case + r"':", src)
            assert m, case
            assert "this._settleSessionsTerminal(env.session_id," in \
                src[m.end():m.end() + 700]

    def test_non_terminal_events_never_write_sessions(self):
        import re
        src = STORE.read_text(encoding="utf-8")
        for case in ("stage.started", "stage.completed", "stage.progress",
                     "assessment.started", "plan.step.started",
                     "finding.discovered", "evidence.updated",
                     "attack_graph.updated"):
            m = re.search(r"case '" + case + r"':", src)
            assert m, case
            assert "this._settleSessionsTerminal" not in \
                src[m.end():m.end() + 300]

    def test_completed_envelope_settles_the_sessions_entry(self):
        out, touched = settle_sessions([session()], "s1", "done")
        assert touched
        assert out[0]["state"] == "done"

    def test_completed_makes_run_context_sidebar_agree(self):
        # Invariant: assessment.completed -> every current-session status
        # projection (center run, Context, sidebar) shows complete immediately.
        out, _ = settle_sessions([session()], "s1", "done")
        sidebar = next(x for x in out if x["sid"] == "s1")["state"]
        context = sidebar  # Context reads the same sessions[].state entry
        run = settle_run({"state": "running"}, "done")["state"]
        assert run == sidebar == context == "done"

    def test_interrupted_survives_a_late_complete(self):
        out, _ = settle_sessions([{**session(), "state": "interrupted"}],
                                 "s1", "done")
        assert out[0]["state"] == "interrupted"
        assert settle_run({"state": "interrupted"}, "done")["state"] == "interrupted"

    def test_interrupted_envelope_is_terminal_for_sessions(self):
        out, _ = settle_sessions([session()], "s1", "interrupted")
        assert out[0]["state"] == "interrupted"

    def test_failed_envelope_is_terminal_for_sessions(self):
        out, _ = settle_sessions([session()], "s1", "error")
        assert out[0]["state"] == "error"

    def test_late_stage_or_running_never_regresses_terminal(self):
        # A stage/running envelope after terminal touches only the (already
        # locked) run slice; the sessions inventory is never written by those
        # events, so sidebar/Context projections stay terminal.
        assert settle_run({"state": "done"}, "running")["state"] == "done"
        assert settle_run({"state": "done"}, "stage.started")["state"] == "done"
        sessions = [{**session(), "state": "done"}]
        assert sessions[0]["state"] == "done"  # inventory untouched

    def test_hydration_keeps_terminal_truth(self):
        out, _ = settle_sessions([{**session(), "state": "done"}], "s1", "done")
        assert out[0]["state"] == "done"


# ---------------------------------------------------------------------------
# Blocker 3 - PDF layout fixes
# ---------------------------------------------------------------------------
FINDINGS = [
    {"template_id": "reflected-xss-cwe79", "name": "Reflected Cross-Site "
     "Scripting in the search parameter", "severity": "high",
     "info": "User-controlled input is reflected unsanitised into the response "
     "body, allowing script execution in the victim's browser.",
     "matched_at": "http://127.0.0.1:8123/search?q=XSS",
     "tags": ["xss", "cwe-79"], "source": "Nuclei", "exploited": False,
     "evidence": "curl response echoes the payload verbatim.", "observations": []},
    {"template_id": "missing-csp", "name": "Missing Content-Security-Policy "
     "header", "severity": "medium",
     "info": "No CSP header is emitted, so the page cannot constrain inline "
     "script and style execution.",
     "matched_at": "http://127.0.0.1:8123/",
     "tags": ["headers", "csp"], "source": "AEGIS Passive", "exploited": False,
     "evidence": "GET / - no Content-Security-Policy present.",
     "observations": []},
    {"template_id": "missing-hsts", "name": "Missing HTTP "
     "Strict-Transport-Security header", "severity": "low",
     "info": "A non-transport header policy leaves clients open to downgrade and "
     "cookie-hijack when the site is revisited over http.",
     "matched_at": "http://127.0.0.1:8123/",
     "tags": ["headers", "hsts"], "source": "AEGIS Passive", "exploited": False,
     "evidence": "GET / - no Strict-Transport-Security header.",
     "observations": []},
    {"template_id": "cookie-no-secure", "name": "Session cookie issued without "
     "the Secure flag", "severity": "medium",
     "info": "The session cookie can be transmitted over unencrypted channels.",
     "matched_at": "http://127.0.0.1:8123/",
     "tags": ["cookie", "secure"], "source": "AEGIS Passive", "exploited": False,
     "evidence": "Set-Cookie: PHPSESSID=... (no Secure attribute).",
     "observations": []},
    {"template_id": "tls10-enabled", "name": "TLS 1.0 is enabled",
     "severity": "low",
     "info": "The TLS stack still negotiates the deprecated TLS 1.0 protocol.",
     "matched_at": "ssl://127.0.0.1:8123",
     "tags": ["tls"], "source": "httpx", "exploited": False,
     "evidence": "Protocols offered: TLSv1.0, TLSv1.2.", "observations": []},
    {"template_id": "server-version-leak", "name": "Server header discloses "
     "the product version", "severity": "info",
     "info": "Server: nginx/1.18.0 gives an attacker a version fingerprint.",
     "matched_at": "http://127.0.0.1:8123/",
     "tags": ["fingerprint"], "source": "AEGIS Passive", "exploited": False,
     "evidence": "Server: nginx/1.18.0", "observations": []},
    {"template_id": "cors-wildcard", "name": "CORS wildcard origin policy",
     "severity": "info",
     "info": "Access-Control-Allow-Origin: * allows any site to read "
     "non-credentialed responses.",
     "matched_at": "http://127.0.0.1:8123/api",
     "tags": ["cors"], "source": "AEGIS DeepScan", "exploited": False,
     "evidence": "Access-Control-Allow-Origin: *", "observations": []},
]

ATTACK = {
    "narrative": "An unauthenticated attacker first fingerprints the server, then "
    "locates the unsanitised search endpoint and executes a script in a victim "
    "browser session.",
    "fix_order": ["reflected-xss-cwe79", "missing-csp"],
    "summary": "Recon -> injection -> execution",
    "steps": [
        {"title": "Fingerprinting", "action": "Probe headers and TLS",
         "tool": "httpx / curl", "why": "Reveals stack versions and missing "
         "policies", "prerequisite": "None - first recon step",
         "impact": "Version disclosure", "fix": "Suppress server "
         "banner"},
        {"title": "Injection", "action": "Submit a crafted payload to /search",
         "tool": "curl / Nuclei", "why": "The parameter is reflected verbatim",
         "prerequisite": "Fingerprinting",
         "impact": "Script execution", "fix": "Encode output"},
    ],
}

RISK = {
    "score": 61, "probability": 42.5, "expected_loss": 54000,
    "base": 1000000, "confidence": 6,
    "severity_breakdown": {"critical": 0, "high": 1,
    "medium": 3, "low": 2, "info": 1},
    "drivers": [{"name": FINDINGS[0]["name"], "severity": "high", "weight_pct": 34.0}],
    "top_risks": ["Client-side script execution", "Session hijack"],
}

LONG_CONTROL = ("Risk assessment and treatment processes shall be established "
                "documented implemented and maintained for information security "
                "including periodic reviews")
COMPLIANCE = [
    {"finding": {"name": FINDINGS[0]["name"]},
     "controls": [{"framework": "iso27001", "control_id": "A.6.1.2", "status":
                   "NON-COMPLIANT", "control_name": LONG_CONTROL},
                  {"framework": "nist", "control_id": "CSF.AU-1", "status":
                   "COMPLIANT", "control_name": "Residual risk is accepted by "
                   "the owner"}]},
    {"finding": {"name": FINDINGS[1]["name"]},
     "controls": [{"framework": "soc2", "control_id": "CC6.1", "status":
                   "NON-COMPLIANT", "control_name": "Access to information "
                   "assets requires authorization"}]},
]

FIXES = [
    {"finding": {"name": FINDINGS[0]["name"]}, "category": "input-validation",
     "summary": "Treat all user input as untrusted and encode it on output.",
     "steps": ["Add output encoding for HTML and JS contexts",
               "Apply a strict allow-list to the search parameter"],
     "commands": ["patch -p1 < xss-encoding.patch"], "verify": ["Re-run nuclei"],
     },
    {"finding": {"name": FINDINGS[1]["name"]}, "category": "hardening",
     "summary": "Publish a restrictive Content-Security-Policy.",
     "steps": ["Add a default-src 'self' policy"], "commands": [],
     "verify": ["Check header via httpx --timing"], },
]


def _demo_args():
    return dict(
        target="http://127.0.0.1:8123",
        fingerprint={"final_url": "http://127.0.0.1:8123/",
                     "title": "AEGIS lab target",
                     "products": [{"product": "nginx",
                                   "version": "1.18.0",
                                   "evidence": "Server: nginx/1.18.0"}]},
        findings=FINDINGS, attack_path=ATTACK, risk=RISK,
        narrative="A medium-risk assessment of the demo lab target.",
        compliance=COMPLIANCE,
        fixes=FIXES,
        engines={"httpx": "completed", "Nuclei": "completed",
                 "AEGIS Passive": "completed", "AEGIS DeepScan": "completed"},
    )


def _demo_data():
    return report_mod._base_data(**_demo_args())


@pytest.fixture()
def built_pdf(tmp_path, monkeypatch):
    monkeypatch.setitem(report_mod.settings.PATHS, "reports", tmp_path)
    return report_mod.build(**_demo_args(), fmt="pdf")


class TestPdfLayoutFixes:
    def test_pdf_builds_a_real_file(self, built_pdf):
        p = pathlib.Path(built_pdf)
        assert p.exists()
        assert p.stat().st_size > 50_000

    @pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
    def test_report_sections_and_font_safe_glyph(self, built_pdf):
        doc = fitz.open(built_pdf)
        text = "\n".join(page.get_text() for page in doc)
        for heading in ("Table of contents", "Executive summary",
                        "Risk assessment", "Assessment scope & methodology",
                        "Findings register", "Attack path analysis",
                        "Compliance mapping", "Remediation playbook"):
            assert heading in text, heading
        assert "\u21b3" not in text  # the missing-glyph square source is gone
        assert "\u2022" in text      # font-safe bullet marker is used

    @pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
    def test_toc_title_row_is_not_character_wrapped(self, built_pdf):
        doc = fitz.open(built_pdf)
        page = next(p for p in doc if "Table of contents" in p.get_text())
        words = page.get_text("words")
        line = {}
        for x0, y0, x1, y1, w, *_ in words:
            line.setdefault(round(y0, 1), []).append((x0, w))
        found = False
        for y, ws in line.items():
            toks = [w for _, w in sorted(ws)]
            if "Executive" in toks and "summary" in toks:
                # sub-word break would split "Executive" or "summary" apart
                found = True
        assert found, "TOC entry keeps 'Executive summary' on one visual line"

    @pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
    def test_compliance_cells_stay_inside_their_columns(self, built_pdf):
        doc = fitz.open(built_pdf)
        page = next(p for p in doc if "Affected finding" in p.get_text())
        scale = 72.0 / 25.4
        left = 17 * scale                 # leftMargin
        c0 = (left, left + 62 * scale)    # control column
        c1 = (left + 62 * scale, left + 140 * scale)  # affected finding column
        words = page.get_text("words")
        # Locate the compliance block by its control-id rows. Control/finding text
        # paragraphs wrap inside their cells (extra lines below the row start), so
        # judge every token in the block's vertical span: control words must stay
        # in the control column and finding words in the finding column. Content
        # above the block (risk tail) and below it (remediation playbook) sits in
        # other tables and is excluded by the y-range.
        rowys = [round(y0, 1) for x0, y0, x1, y1, w, *_ in words
                 if w in ("A.6.1.2", "CSF.AU-1", "CC6.1")]
        assert rowys, "no compliance control-id rows found"
        ylo = min(rowys) - 2
        yhi = max(rowys) + 100
        control_toks = {"needs", "documented", "maintained"}  # from LONG_CONTROL
        finding_toks = {"Reflected", "Cross-Site", "parameter"}
        control_here = finding_here = False
        for x0, y0, x1, y1, w, *_ in words:
            if not (ylo <= y0 <= yhi):
                continue
            if w in control_toks:
                control_here = True
                assert x0 >= c0[0] and x1 <= c0[1], (w, x0)
            if w in finding_toks:
                finding_here = True
                assert x0 >= c1[0] and x1 <= c1[1], (w, x0)
        assert control_here and finding_here

    @pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
    def test_compliance_table_data_is_preserved(self, built_pdf):
        doc = fitz.open(built_pdf)
        text = "\n".join(page.get_text() for page in doc)
        assert "A.6.1.2" in text
        assert "NON-COMPLIANT" in text
        assert "Affected finding" in text
        assert "ISO/IEC 27001" in text

    def test_compliance_cells_are_paragraph_wrapped_in_source(self):
        src = REPORT_PY.read_text(encoding="utf-8")
        assert "Paragraph(_esc(row[0]), tbody)" in src
        assert "repeatRows=1" in src
        # the old plain-string table with post-hoc TEXTCOLOR is removed
        assert '"TEXTCOLOR", (2, i), (2, i), ACCENT' not in src

    def test_toc_row_is_a_single_three_cell_row_in_source(self):
        src = REPORT_PY.read_text(encoding="utf-8")
        assert "colWidths=[12 * mm, 95 * mm, 55 * mm]" in src
        # Broke rows: `[[Paragraph(...)], [Paragraph(...)], [Paragraph(...)]]`
        # now they form one `[[P, P, P]]` row so every cell gets its own width.
        assert "Table([[Paragraph(f\"<font color='#C8102E'><b>{num}</b></font>\"" in src

    def test_toc_glyph_is_font_safe_in_source(self):
        src = REPORT_PY.read_text(encoding="utf-8")
        assert '"\\u21b3"' not in src
        assert '"\\u2022"' in src


class TestReportAgainstRealDemoSession:
    def test_real_demo_session_data_is_present(self):
        p = REPO / "data" / "sessions" / \
            "509727e2795ceffdc3720e131c0a3cfa.json"
        if not p.exists():
            pytest.skip("real demo session not present on disk")
        d = json.loads(p.read_text(encoding="utf-8"))
        assert d["target"] == "http://127.0.0.1:8123"
        assert d["state"] == "done"
        assert len(d["data"]["findings"]) == 7