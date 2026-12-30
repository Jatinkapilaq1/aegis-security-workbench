"""Area D (v0.2.6 FINAL PRODUCT UX): report layout at the printable boundaries.

D1 - the attack-path page: every step (frame + label/value rows + command
demonstration) must sit inside BOTH printable boundaries of the A4 body. Long URLs and
commands wrap inside their Paragraph cells (no single token may cross the right margin,
no cell may be placed off-frame). D2 - methodology tables: long engine purposes and
product evidence wrap inside their columns (Paragraph cells + auto row heights).
"""
import pathlib
import re
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_v032_visual_release_blockers import _demo_args  # reuse the demo dataset

from aegis.reporting import report as report_mod

try:
    import fitz
except Exception:  # pragma: no cover
    fitz = None

SCALE = 72.0 / 25.4
LEFT = 18 * SCALE            # leftMargin
RIGHT_EDGE = (210 - 18) * SCALE   # rightMargin boundary in points
HEADER_BAND = 30.0          # decorative full-bleed header lives above this y
FOOTER_BAND = 795.0         # decorative footer below this y


def _content_words(page):
    """Words from the content frame only - excludes the full-bleed page header
    band ('AEGIS SECURITY AUDIT', 'Page N') drawn outside the frame."""
    return [w for w in page.get_text("words")
            if HEADER_BAND < w[1] <= w[3] and w[1] < FOOTER_BAND]


def _heavy_args():
    """The adversarial attack path: long URLs, long commands, long prose - routes
    straight to the D1 wrap/overflow paths."""
    args = _demo_args()
    long_url = ("http://127.0.0.1:8123/vulnerabilities/fi/?page=../../../../etc/passwd"
                + "&debug=1&backup=/var/backups/app_release_2024-09-01.tar.gz"
                + "&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"[:160])
    long_cmd = ("sqlmap -u \"http://127.0.0.1:8123/search?q=term\" --batch --risk=3 "
                "--level=5 --dbms=mysql --technique=BEUST --dump "
                "--threads=4")[:200]
    attack = dict(args["attack_path"])
    attack["steps"] = attack["steps"] + [
        {"title": "Command injection through the legacy diagnostic endpoint",
         "action": "Plant a payload in the q parameter that the endpoint passes "
                   f"unfiltered to a shell:\n{long_url}",
         "tool": long_cmd,
         "why": "The endpoint pipes the parameter into subprocess without an "
                "allow-list, so metacharacters reach the shell.",
         "prerequisite": "Injection",
         "impact": "Remote command execution on the web application host with the "
                   "service account; lateral movement becomes the next step.",
         "fix": "Move to a strict allow-list, disable the endpoint, and run the "
                "process under an unprivileged service account.",
         "example": long_cmd + "\nwhoami; id; cat /etc/passwd | head -5",
        },
        {
         "title": "ssrf-probe-advanced",
         "action": f"Follow the redirect chain from {long_url} to an internal "
                   "metadata service and leak the cloud credential document.",
         "tool": "curl -s --max-time 10 " + long_url,
         "why": "No egress filtering validates the upstream host.",
         "prerequisite": "Command injection through the legacy diagnostic endpoint",
         "impact": "Credential exposure.",
         "fix": "Egress allow-list and SSRF filtering.",
        },
    ]
    args["attack_path"] = attack
    args["engines"] = dict(args["engines"])
    args["engines"]["AEGIS DeepScan = an authenticated multi-stage probe that "
                    "exercises login, parameter tampering and session handling "
                    "in a controlled lab harness"] = "completed"
    return args


@pytest.fixture()
def heavy_pdf(tmp_path, monkeypatch):
    monkeypatch.setitem(report_mod.settings.PATHS, "reports", tmp_path)
    return report_mod.build(**_heavy_args(), fmt="pdf")


@pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
class TestTableOfContentsRealPageNumbers:
    """D3: every TOC numeral is the genuine destination page of its section,
    read back from the pass-1 build - never fabricated, no dot-leader residue."""

    def test_toc_page_numbers_match_real_section_pages(self, heavy_pdf):
        doc = fitz.open(heavy_pdf)
        toc_idx = next(i for i, p in enumerate(doc)
                       if "Table of contents" in p.get_text())
        lines = [l.strip() for l in doc[toc_idx].get_text().splitlines()
                 if l.strip()]
        idx = next(i for i, l in enumerate(lines)
                   if "Table of contents" in l) + 1
        entries = []
        while (idx + 2 < len(lines)
               and lines[idx].lstrip(".").isdigit()):
            if not lines[idx + 2].isdigit():
                break
            entries.append((lines[idx], lines[idx + 1], int(lines[idx + 2])))
            idx += 3
        assert entries, "no TOC number|title|page triples found"
        for num, title, shown in entries:
            pat = re.compile(r"^%s\s+%s$" % (re.escape(num), re.escape(title)))
            found = None
            for pno, page in enumerate(doc):
                if pno == toc_idx:
                    continue
                for line in page.get_text().splitlines():
                    if pat.match(line.strip()):
                        found = pno + 1
                        break
                if found:
                    break
            assert found is not None, (num, title)
            assert shown == found, (num, title, shown, found)
        assert not any(("." * 38) in l or "....." in l for l in lines), \
            "dot-leader placeholder leaked into the shipped TOC"


@pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
class TestAttackPathInsidePrintableBoundaries:
    def test_no_token_crosses_the_page_on_attack_pages(self, heavy_pdf):
        doc = fitz.open(heavy_pdf)
        attack_pages = [p for p in doc if "Attack path analysis" in p.get_text()
                        or "STEP " in p.get_text()]
        assert attack_pages, "attack path pages not found"
        for page in attack_pages:
            for x0, y0, x1, y1, w, *_ in _content_words(page):
                assert x0 >= LEFT - 2.0, (w, x0, page.number)
                assert x1 <= RIGHT_EDGE + 2.0, (w, x1, page.number)

    def test_attack_steps_render_step_title_and_boxes(self, heavy_pdf):
        doc = fitz.open(heavy_pdf)
        text = " ".join(p.get_text() for p in doc).replace("\n", " ")
        for title in ("Fingerprinting", "Injection",
                      "Command injection through the legacy diagnostic endpoint"):
            assert title in text

    def test_long_command_wraps_not_xero(self, heavy_pdf):
        """Every rendered token on attack pages is bounded in width (mono command
        text wraps via CJK) - no 200-char single token survives unwrapped. A raw
        unwrapped URL would span far more than the frame width."""
        doc = fitz.open(heavy_pdf)
        for page in doc:
            if "STEP " not in page.get_text():
                continue
            for x0, y0, x1, y1, w, *_ in _content_words(page):
                assert (x1 - x0) <= (RIGHT_EDGE - LEFT + 4), (w, x1 - x0)


@pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
class TestMethodologyTablesWrap:
    def test_engine_purpose_wraps_in_its_column(self, heavy_pdf):
        doc = fitz.open(heavy_pdf)
        page = next(p for p in doc if "Runtime engine coverage" in p.get_text())
        pwidth = {round(x1, 1) for x0, y0, x1, y1, w, *_ in page.get_text("words")
                  if w in ("harness", "exercises", "parameter")}
        # column 2 nominal span: 18 + 45 .. 18 + 170 = 63..188mm = 178.6..533pt
        for x1 in pwidth:
            assert x1 <= RIGHT_EDGE + 2.0, x1
        assert pwidth, "engine purpose tokens not found"

    def test_all_tables_stay_within_frame(self, heavy_pdf):
        """Programmatic sweep: on EVERY page, no token may cross either margin."""
        doc = fitz.open(heavy_pdf)
        for page in doc:
            for x0, y0, x1, y1, w, *_ in _content_words(page):
                assert x0 >= LEFT - 2.0, (w, x0, page.number)
                assert x1 <= RIGHT_EDGE + 2.0, (w, x1, page.number)