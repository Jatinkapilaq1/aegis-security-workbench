"""WP-11 - frontend rendering-sink hardening regression tests.

Covers (a) static no-unescaped-interpolation assertions at every formerly unsafe sink,
(b) hostile-content / attribute-injection / URL-context mirrors of the escaping primitives,
and (c) the adjacent F1-27, F1-28, F1-29 and F1-32 presentation fixes.

WP-19 F1-30 is treated accurately: FALSE POSITIVE for current exploitability, unsafe-sink
hygiene CONFIRMED. These tests guard the hygiene only; they do not assert an active exploit.
"""
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
STATIC = REPO / "aegis" / "web" / "static"
INDEX = STATIC / "index.html"
CSS = STATIC / "css" / "workspace.css"
JS = STATIC / "js"


def _read(p):
    return p.read_text(encoding="utf-8")


class TestCompleteSinkInventory:
    def test_no_remaining_dangerous_sink_kinds(self):
        blob = "\n".join(_read(p) for p in STATIC.rglob("*")
                         if p.suffix.lower() in (".js", ".html"))
        for dangerous in ("outerHTML", "insertAdjacentHTML", "v-html",
                          "document.write", "createContextualFragment"):
            assert dangerous not in blob

    def test_escaped_severity_count_sink(self):
        html = _read(INDEX)
        assert "<b class=\"${cls}\">${escapeHtml(sev[k])}</b>" in html
        assert '<span class="n">${escapeHtml(sev[k])}</span>' in html

    def test_escaped_session_state_attribute(self):
        html = _read(INDEX)
        assert 'class="dot ${escapeHtml(s.state || "")}"' in html

    def test_escaped_report_data_sid_attribute(self):
        html = _read(INDEX)
        assert 'data-sid="${escapeHtml(state.sid || "")}"' in html

    def test_lookup_hint_counts_are_coerced(self):
        html = _read(INDEX)
        assert "const asCount = (v) => Math.max(0, Number(v) || 0);" in html
        assert "${findingCount} finding" in html

    def test_metric_probability_is_coerced(self):
        html = _read(INDEX)
        assert "const pct = Number(risk.probability) || 0;" in html
        assert "${escapeHtml(sb[k])}" in html

    def test_module_sinks_escaped(self):
        dash = _read(JS / "dashboard.js")
        main = _read(JS / "main.js")
        panels = _read(JS / "panels.js")
        assert "${esc(s.findings)} findings" in dash
        assert '<span class="sev-chip sev-${k}">${esc(sev[k])}' in dash
        assert "${esc(sev[k])} finding" in main
        assert "${esc(count)}/${esc(count)}" in main
        assert "${esc(s.findings)} findings" in panels
        assert "· v${esc(a.version)}" in panels


class TestHostileContentMirrors:
    """Python mirrors of the JS escaping primitives (the repo's deterministic pattern)."""

    @staticmethod
    def _escape_html(s):
        return (str(s if s is not None else "").replace("&", "&amp;")
                .replace("<", "&lt;").replace(">", "&gt;")
                .replace('"', "&quot;").replace("'", "&#39;"))

    @staticmethod
    def _esc(s):
        table = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}
        return "".join(table.get(c, c) for c in str(s if s is not None else ""))

    @staticmethod
    def _sev_line(sev):
        out = []
        for k, cls in (("critical", "c"), ("high", "h"), ("medium", "m"), ("low", "l")):
            if sev.get(k):
                out.append(f'<b class="{cls}">{TestHostileContentMirrors._escape_html(sev[k])}</b>{k[0]} ')
        return '<span class="sevline">' + ("".join(out) or "") + "</span>"

    @staticmethod
    def _inline(text):
        s = TestHostileContentMirrors._esc(text)
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
        s = re.sub(r"\[([^\]]+)\]\((https?://[^\s)]+)\)",
                   r'<a href="\2" target="_blank" rel="noopener noreferrer">\1</a>', s)
        return s

    def test_script_tag_is_neutralised_in_text_context(self):
        assert "<script>" not in self._escape_html('<script>alert(1)</script>')
        assert "&lt;script&gt;" in self._escape_html('<script>alert(1)</script>')

    def test_attribute_breakout_is_neutralised(self):
        payload = 'x" onmouseover="alert(1)'
        assert '"' not in self._esc(payload)
        assert "&quot;" in self._esc(payload)
        assert "&#39;" in self._esc("x' onerror='alert(1)")

    def test_severity_count_hostile_string_is_escaped(self):
        rendered = self._sev_line({"critical": '<img src=x onerror=alert(1)>'})
        assert "<img" not in rendered
        assert "&lt;img" in rendered

    def test_javascript_and_data_urls_are_not_anchors(self):
        for payload in ("[x](javascript:alert(1))", "[x](data:text/html,<script>)"):
            assert "<a " not in self._inline(payload)

    def test_https_url_keeps_safe_href_and_rel(self):
        out = self._inline("[docs](https://example.com/a?b=1)")
        assert 'href="https://example.com/a?b=1"' in out
        assert 'rel="noopener noreferrer"' in out

    def test_url_with_quote_cannot_break_attribute(self):
        out = self._inline('[x](https://example.com/" onmouseover="alert(1))')
        assert 'onmouseover="alert(1)"' not in out

    def test_renderer_inline_source_matches_mirror_contract(self):
        js = _read(JS / "renderer.js")
        assert r"https?:\/\/[^\s)]+" in js
        assert 'rel="noopener noreferrer"' in js


class TestAdjacentPresentationFixes:
    def test_f127_stop_button_tracks_run_state(self):
        main = _read(JS / "main.js")
        html = _read(STATIC / "workspace.html")
        assert "composer-stop" in html and 'class="btn small ghost hide"' in html
        assert "btn.classList.toggle('hide', !canStop)" in main
        assert "api.stop(sid)" in main

    def test_f128_profile_is_labelled_presentation_only(self):
        rh = _read(JS / "reportHistory.js")
        modal = _read(JS / "newAssessment.js")
        assert "presentation-only preview" in rh
        assert "DEFAULT PREVIEW" in rh
        assert "presentation only" in modal

    def test_f129_legacy_overclaim_corrected(self):
        html = _read(INDEX)
        lower = html.lower()
        for stale in ("complete assessment", "llm-built attack path",
                      "risk quantified in dollars", "multi-engine vulnerability scanning"):
            assert stale not in lower
        assert "disabled by default" in lower
        assert "not represented as world-ready" in lower

    def test_f132_reduced_motion_is_respected(self):
        css = _read(CSS)
        assert "@media (prefers-reduced-motion: reduce)" in css
        assert "animation: none !important" in css
        assert "transition-duration: 0.001ms !important" in css
