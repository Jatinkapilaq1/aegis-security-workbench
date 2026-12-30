"""OR-2F components: translate RenderComponents into ReportLab flowables.

Presentation-only. Every semantic literal (severity, posture, exploitability, claim strength,
verification state, negative state, root-cause state, command text) is copied verbatim from
the RenderDocument / composition content. This module decides layout/form/emphasis only:
headers, run rows, tables, mono blocks, chips, timeline rows.

Long/atomic content (URLs, IPv6, 256-char evidence ids, long commands, long narrative text)
is wrapped (splitLongWords) so it can never overflow or clip the safe box.

Design discipline (visual hardening round): full-width navy bars are removed in favour of
white space, thin rules, quiet surfaces and a small AEGIS red accent; severity colors remain
metadata-only; machine labels keep their canonical raw token in a small mono alongside the
humanized phrasing; booleans are never rendered as Python literals; timestamps never render
as raw epoch floats; internal references never render as raw dict key dumps.
"""
from reportlab.lib import colors as _rl_colors
from reportlab.lib.enums import TA_LEFT, TA_RIGHT
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (KeepTogether, Paragraph, Spacer, Table,
                                TableStyle, Flowable)
from reportlab.pdfbase import pdfmetrics

from aegis.rendering import model as M
from aegis.rendering import theme as T

# Reuse the proven font-resolution strategy: register under OR2F family names.
_FONTS = T.font_paths()


def register_fonts():
    """Register OR2F fonts idempotently. Returns the resolved family dict."""
    from reportlab.pdfbase.ttfonts import TTFont
    if getattr(register_fonts, "_done", False):
        return _FONTS
    pdfmetrics.registerFont(TTFont(T.FONT_SANS, _FONTS["sans"]))
    pdfmetrics.registerFont(TTFont(T.FONT_SANS_BOLD, _FONTS["sans_bold"]))
    pdfmetrics.registerFont(TTFont(T.FONT_SANS_ITALIC,
                                   _FONTS.get("sans_italic", _FONTS["sans"])))
    pdfmetrics.registerFont(TTFont(T.FONT_SANS_BOLD_ITALIC,
                                   _FONTS.get("sans_bolditalic", _FONTS["sans_bold"])))
    pdfmetrics.registerFont(TTFont(T.FONT_MONO, _FONTS["mono"]))
    pdfmetrics.registerFont(TTFont(T.FONT_MONO_BOLD,
                                   _FONTS.get("mono_bold", _FONTS["mono"])))
    pdfmetrics.registerFontFamily(
        T.FONT_SANS, normal=T.FONT_SANS, bold=T.FONT_SANS_BOLD,
        italic=T.FONT_SANS_ITALIC, boldItalic=T.FONT_SANS_BOLD_ITALIC)
    register_fonts._done = True
    return _FONTS


# ---------------------------------------------------------------------------
# Styles (typography tokens -> ParagraphStyles)
# ---------------------------------------------------------------------------
def _font(kind, weight):
    if kind == "mono":
        return T.FONT_MONO_BOLD if weight == "bold" else T.FONT_MONO
    return T.FONT_SANS_BOLD if weight == "bold" else T.FONT_SANS


def _style(name, size, leading, font, color, space_before=0, space_after=0,
           keep_with_next=False, left_indent=0, text_color=None, alignment=TA_LEFT,
           split_long_words=True):
    return ParagraphStyle(
        name=name, fontName=font, fontSize=size, leading=leading,
        textColor=text_color or T.rl_color(color), spaceBefore=space_before,
        spaceAfter=space_after, keepWithNext=keep_with_next, leftIndent=left_indent,
        alignment=alignment, splitLongWords=split_long_words, wordWrap="CJK",
        allowWidows=0, allowOrphans=0)


def build_styles():
    s = {}
    ts = T.TypeScale()

    def _mk(name, token, color, sb=0, sa=0, keep=False, indent=0, align=TA_LEFT,
            split=True):
        size, leading, kind, weight = ts.__getattribute__(token)
        s[name] = _style(name, size, leading, _font(kind, weight), color,
                         sb, sa, keep, indent, alignment=align, split_long_words=split)
    _mk("display", "display", "ink", sb=0, sa=6)
    _mk("report_title", "report_title", "ink", sb=0, sa=4)
    _mk("section_title", "section_title", "ink", sa=6, keep=True)
    _mk("block_title", "block_title", "dark", sb=4, sa=3, keep=True)
    _mk("body", "body", "text", sa=4)
    _mk("caption", "caption", "text_2", sa=3)
    _mk("metadata", "metadata", "text_2", sa=2)
    _mk("footnote", "footnote", "text_2", sa=2)
    _mk("code", "code", "code_fg", sa=3)
    _mk("table", "table", "text")
    _mk("table_header", "table_header", "ink")
    _mk("toc", "toc", "text", sa=1)
    _mk("eyebrow", "eyebrow", "text_2", sb=2, sa=1, keep=True)
    _mk("eyebrow_flow", "eyebrow", "text_2", sb=2, sa=1, keep=False)
    _mk("discovery", "discovery", "ink", sa=4)
    _mk("finding_title", "finding_title", "ink", sa=3, keep=True)
    _mk("state_line", "state_line", "ink", sb=2, sa=3, keep=True)
    s["code"] = _style("code", *ts.code[:2], _font("mono", "normal"), "code_fg",
                       2, 2, split_long_words=True)
    s["code_block_title"] = ParagraphStyle(
        "code_block_title", parent=s["code"], fontName=T.FONT_MONO_BOLD,
        textColor=T.rl_color("dark"))
    s["chip"] = ParagraphStyle(
        "chip", fontName=T.FONT_SANS_BOLD, fontSize=8, leading=11,
        textColor=T.rl_color("white"), spaceAfter=4)
    s["kv_label"] = ParagraphStyle(
        "kv_label", fontName=T.FONT_SANS_BOLD, fontSize=8.5, leading=11,
        textColor=T.rl_color("text_2"), spaceAfter=2)
    s["kv_value"] = ParagraphStyle(
        "kv_value", fontName=T.FONT_SANS, fontSize=8.5, leading=11,
        textColor=T.rl_color("text"), spaceAfter=2, splitLongWords=True,
        wordWrap="CJK")
    s["subtitle"] = ParagraphStyle("subtitle", fontName=T.FONT_SANS, fontSize=9.5,
                                   leading=13, textColor=T.rl_color("text_2"),
                                   spaceAfter=6)
    s["toc_entry"] = ParagraphStyle("toc_entry", fontName=T.FONT_SANS, fontSize=9,
                                    leading=14, textColor=T.rl_color("text"),
                                    spaceAfter=2, leftIndent=0)
    s["timeline_head"] = ParagraphStyle(
        "timeline_head", fontName=T.FONT_SANS_BOLD, fontSize=9.5, leading=13.6,
        textColor=T.rl_color("ink_2"), spaceAfter=1, keepWithNext=1)
    s["meta_caption"] = ParagraphStyle(
        "meta_caption", fontName=T.FONT_SANS, fontSize=8.5, leading=11.5,
        textColor=T.rl_color("text_2"), spaceAfter=1)
    s["mono_small"] = _style("mono_small", 7.5, 10, T.FONT_MONO, "text_2",
                             1, 1, split_long_words=True)
    return s


STYLES = build_styles()


# ---------------------------------------------------------------------------
# Building blocks
# ---------------------------------------------------------------------------
def paragraph(text, style_name="body"):
    return Paragraph(_escape(text), STYLES[style_name])


def _escape(text):
    # ReportLab paragraphs interpret XML-ish markup; escape user/evidence text so it is
    # presented literally, never as markup.
    if text is None:
        return ""
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _strip_field_prefix(text):
    """Presentation-only cleanup: the frozen synthesis vocabulary opens executive material
    risk statements with the lowercase field key ``finding ``. Strip that prefix when it is
    present so the client-facing prose reads as prose; the claim is unchanged beyond the
    prefix and ReportComposition is never edited."""
    if isinstance(text, str) and text.startswith("finding "):
        return text[len("finding "):]
    return text


def mono_paragraph(text):
    return Paragraph(_escape(text), STYLES["code"])


BLOCK_KINDS = set()  # placeholder to keep block-title call-sites stable


def _vc(value):
    """Present a value cell: plain string or a wrapped stringified list."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(str(x) for x in value)
    return str(value)


def code_block(text, title=None):
    inner = Paragraph(_escape(text), STYLES["code"])
    bg = Table([[inner]], colWidths=[T.BODY_WIDTH - T.SPACE_M])
    bg.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), T.rl_hex(T.COLORS.code_bg)),
        ("BOX", (0, 0), (-1, -1), 0.5, T.rl_hex(T.COLORS.line)),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    parts = []
    if title:
        parts.append(Paragraph(_escape(title), STYLES["code_block_title"]))
    parts.append(bg)
    return KeepTogether(parts)


def _SEV_KEYS():
    return ("critical", "high", "medium", "low", "info", "neutral")


def severity_chip(label, sev):
    """Restrained severity chip: small colored fill + white label (metadata only)."""
    color = T.rl_color("sev_" + sev) if sev in _SEV_KEYS() else T.rl_color("neutral")
    style = ParagraphStyle("chip_use", parent=STYLES["chip"])
    cell = Paragraph(_escape(label.upper()), style)
    t = Table([[cell]], colWidths=[None])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), color),
        ("BOX", (0, 0), (-1, -1), 0, color),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]))
    t.hAlign = "LEFT"
    return t


def _tick(width=5, height=11, color="accent"):
    """Small precise colored square used as a restrained accent marker."""
    c = T.rl_color(color)
    t = Table([[""]], colWidths=[width], rowHeights=[height])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), c),
        ("BOX", (0, 0), (-1, -1), 0, c),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    t.hAlign = "LEFT"
    return t


def _marked_head(flowable, color="accent"):
    """A restrained headline: small accent square + text flowable on one line."""
    tick = _tick(width=5, height=12, color=color)
    t = Table([[tick, flowable]], colWidths=[9, T.BODY_WIDTH - 9], hAlign="LEFT")
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    return t


def _kv_table(rows, col_widths=None):
    """rows: list of (label, value). Values preserved verbatim and wrapped."""
    data = [[Paragraph(_escape(str(l)), STYLES["kv_label"]),
             Paragraph(_escape(_vc(v)), STYLES["kv_value"])]
            for l, v in rows if v is not None and str(v) != ""]
    widths = col_widths or [T.BODY_WIDTH * 0.32, T.BODY_WIDTH * 0.68]
    t = Table(data, colWidths=widths, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 1),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, T.rl_hex(T.COLORS.line)),
    ]))
    return t


def simple_table(header, rows, widths=None):
    """Generic table with wrapped cells; never clips (splitLongWords inside cells)."""
    data = [[Paragraph(_escape(str(c)), STYLES["table_header"]) for c in header]]
    for row in rows:
        data.append([Paragraph(_escape(_vc(c)), STYLES["table"]) for c in row])
    if widths is None:
        n = max(1, len(header))
        widths = [T.BODY_WIDTH / n] * n
    t = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), T.rl_hex(T.COLORS.surface_alt)),
        ("BOX", (0, 0), (-1, -1), 0.5, T.rl_hex(T.COLORS.line)),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, T.rl_hex(T.COLORS.line)),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]
    t.setStyle(TableStyle(style))
    return t


def basis_line(aliases, label="Basis"):
    """Thin mono traceability line: ``Basis: CASE-01 · E-01 · T-01``."""
    if not aliases:
        return None
    return Paragraph(_escape(f"{label}: " + " · ".join(str(a) for a in aliases)),
                     STYLES["mono_small"])


# ---------------------------------------------------------------------------
# Editorial components
# ---------------------------------------------------------------------------
def _posture_compact(data):
    parts = [Paragraph("SECURITY POSTURE", STYLES["eyebrow"])]
    if data.get("machine"):
        parts.append(Paragraph(_escape("Machine state: " + str(data["machine"])),
                               STYLES["mono_small"]))
    bl = basis_line(data.get("basis"))
    if bl:
        parts.append(Spacer(1, T.SPACE_XS))
        parts.append(bl)
    return parts


def _scope(data):
    rows = data.get("surfaces") or []
    if not rows:
        return []
    parts = [Paragraph("ASSESSED SURFACES", STYLES["eyebrow"])]
    parts.append(_kv_table(rows, [T.BODY_WIDTH * 0.22, T.BODY_WIDTH * 0.78]))
    return parts


def _posture_editorial(data):
    parts = []
    parts.append(Paragraph("SECURITY POSTURE", STYLES["eyebrow"]))
    parts.append(_marked_head(
        Paragraph(_escape(M.human_label(data.get("posture")) or "—"),
                  STYLES["discovery"])))
    parts.append(Spacer(1, T.SPACE_S))
    if data.get("statement"):
        parts.append(paragraph(data["statement"], "body"))
    if data.get("machine"):
        parts.append(Paragraph(_escape("Machine state: " + str(data["machine"])),
                               STYLES["mono_small"]))
    bl = basis_line(data.get("basis"))
    if bl:
        parts.append(Spacer(1, T.SPACE_XS))
        parts.append(bl)
    return parts


def _exec_risk(data):
    parts = []
    if data.get("statement"):
        parts.append(Paragraph("MATERIAL FINDING", STYLES["eyebrow"]))
        parts.append(paragraph(_strip_field_prefix(data["statement"]), "body"))
    kv = []
    if data.get("claim_strength"):
        kv.append(("Claim strength", M.human_label(data["claim_strength"])))
    if data.get("case_aliases"):
        kv.append(("Case", ", ".join(data["case_aliases"])))
    if kv:
        parts.append(_kv_table(kv))
    return parts


def _good_news(data):
    parts = []
    if data.get("statement"):
        parts.append(paragraph(data["statement"], "body"))
    kv = []
    if data.get("claim_strength"):
        kv.append(("Claim strength", M.human_label(data["claim_strength"])))
    if data.get("case_aliases"):
        kv.append(("Case", ", ".join(data["case_aliases"])))
    if kv:
        parts.append(_kv_table(kv))
    return parts


def _risk_table(data):
    rows = data.get("rows") or []
    if not rows:
        return []
    header = ["Finding", "Surface / Asset", "Exploitability", "Claim", "Verification"]
    trows = []
    for r in rows:
        finding = r.get("finding") or "—"
        if r.get("case_alias") and r.get("case_alias") != "—":
            finding = f"{finding}  ({r['case_alias']})"
        trows.append([
            finding,
            r.get("surface") or "—",
            M.human_label(r.get("exploitability") or "—"),
            M.human_label(r.get("claim") or "—"),
            M.human_label(r.get("verification") or "—"),
        ])
    widths = [T.BODY_WIDTH * 0.34, T.BODY_WIDTH * 0.13,
              T.BODY_WIDTH * 0.16, T.BODY_WIDTH * 0.13, T.BODY_WIDTH * 0.24]
    # The exec risk statement is rendered once, labelled, in the Executive section; the risk
    # table communicates the same finding through name/surface/status without repeating prose.
    return [simple_table(header, trows, widths)]


def _verification_summary(data):
    parts = []
    parts.append(Paragraph("VERIFICATION POSTURE", STYLES["eyebrow"]))
    counts = data.get("counts") or {}
    active = [("Verified fixed", counts.get("verified_fixed_count", 0)),
              ("Still present", counts.get("still_present_count", 0)),
              ("Not reproduced", counts.get("not_reproduced_count", 0)),
              ("Inconclusive", counts.get("inconclusive_count", 0)),
              ("Unavailable", counts.get("unavailable_count", 0)),
              ("Not retested", counts.get("not_retested_count", 0))]
    active = [(k, v) for k, v in active if v > 0]
    if not active:
        parts.append(paragraph("No verification records are present in this projection.",
                               "body"))
        return parts
    parts.append(_marked_head(Paragraph(
        _escape(" · ".join(f"{k}: {v}" for k, v in active)), STYLES["state_line"])))
    if counts.get("not_retested_count"):
        parts.append(Paragraph(_escape("Retest outstanding · %s" %
                                       counts["not_retested_count"]),
                               STYLES["caption"]))
    return parts


def _verification_row(data):
    state = data.get("state")
    cases = data.get("case_aliases") or ["—"]
    color = "neutral"
    if state and str(state).upper() in ("VERIFIED_FIXED", "VERIFIED_IMPROVED"):
        color = "success"
    raw = f"   ·   raw: {state}" if state else ""
    row = _marked_head(Paragraph(
        _escape(f"{M.human_label(state) or 'Verification'}{raw}"),
        STYLES["state_line"]), color=color)
    parts = [row]
    bl = basis_line(cases)
    if bl:
        parts.append(bl)
    return parts


def _case_state(data):
    cases = data.get("case_alias") or "—"
    expl = M.human_label(data.get("exploitability") or "—")
    state_color = {
        "exploitable": "accent",
        "not_exploitable": "success",
    }.get(str(data.get("exploitability") or "").lower(), "neutral")
    head = _marked_head(Paragraph(_escape(f"{cases}  ·  {expl}"), STYLES["state_line"]),
                        color=state_color)
    return [head]


def _finding_header_flowables(data):
    """Finding banner, title, matched surface and first status row as individual flowables.

    Returned un-kept so a section can group them with its own heading; ``_finding`` wraps
    the same list in a KeepTogether for its own header guarantee (RF-038/RF-039)."""
    sev = data.get("severity") or "unrated"
    alias = data.get("case_alias") or data.get("finding_alias") or "CASE"
    head = Paragraph(_escape(f"FINDING {alias}   {sev.upper() if sev else '—'}"),
                     STYLES["finding_title"])
    header = [_marked_head(head)]
    if data.get("name"):
        header.append(Paragraph(_escape(data["name"]), STYLES["block_title"]))
    if data.get("matched_at"):
        header.append(Paragraph(_escape(f"Matched at: {data['matched_at']}"),
                                STYLES["caption"]))
    header.append(Spacer(1, T.SPACE_XS))
    strip = [
        ("Exploitability", M.human_label(data.get("exploitability") or "—")),
        ("Root cause", M.human_label(data.get("root_cause") or "—")),
        ("Verification", M.human_label(data.get("verification") or "—")),
        ("Claim", M.human_label(data.get("claim_strength") or "—")),
    ]
    header.append(_kv_table(strip, [T.BODY_WIDTH * 0.24, T.BODY_WIDTH * 0.76]))
    return header


def _finding(data):
    # The finding banner, title, matched surface and first status row travel together: a
    # page break can never orphan the banner from the finding body it introduces.
    parts = [KeepTogether(_finding_header_flowables(data))]
    attrs = [("Case", data.get("case_alias") or "—"),
             ("Finding", data.get("finding_alias") or "—")]
    if data.get("attack_path"):
        attrs.append(("Attack path", data["attack_path"]))
    if len(attrs) > 1:
        parts.append(_kv_table([(k, v) for k, v in attrs if v and str(v) != "—"]))
    return parts


def _negative(data):
    parts = []
    state = data.get("state")
    head_txt = "NEGATIVE RESULT" if state and str(state).upper() == "TESTED_NOT_OBSERVED" \
        else "NEGATIVE INTELLIGENCE"
    parts.append(Paragraph(head_txt, STYLES["eyebrow"]))
    if state:
        parts.append(_marked_head(Paragraph(
            _escape(f"{M.human_label(state)}   ·   raw: {state}"),
            STYLES["state_line"]), color="neutral"))
    if data.get("statement"):
        parts.append(paragraph(data["statement"], "body"))
    kv = []
    if data.get("case_alias"):
        kv.append(("Case", data["case_alias"]))
    if data.get("material"):
        kv.append(("Material", data["material"]))
    if kv:
        parts.append(_kv_table(kv))
    return parts


def _systemic(data):
    parts = []
    rtype = data.get("relationship_type")
    state = data.get("root_cause_state")
    cases = data.get("case_aliases") or []
    shared = str(rtype or "").lower() == "same_root_cause" and len(cases) >= 2
    if shared:
        confirmed = str(state or "").upper() == "CONFIRMED_ROOT_CAUSE"
        accent = "accent" if confirmed else "neutral"
        parts.append(Paragraph("ROOT CAUSE", STYLES["eyebrow"]))
        parts.append(_marked_head(Paragraph(
            _escape(M.human_label(state) or rtype or "Root cause"), STYLES["discovery"]),
            color=accent))
        parts.append(Paragraph(
            _escape("Multiple findings share an explicitly recorded root cause."),
            STYLES["body"]))
        parts.append(Spacer(1, T.SPACE_S))
        # Shared bracket: each case alias on the left, a vertical stem in the middle with
        # top/bottom arms, and the shared root-cause label on the right. Association, not
        # direction or causality - no arrows are ever drawn.
        n = len(cases)
        label_txt = (M.human_label(state) or "Root cause").upper()
        data_cells = [
            [Paragraph(_escape(c), STYLES["timeline_head"]), "",
             (Paragraph(_escape(label_txt), STYLES["timeline_head"]) if i == 0 else "")]
            for i, c in enumerate(cases)]
        bracket = Table(data_cells,
                        colWidths=[T.BODY_WIDTH * 0.18, 24, T.BODY_WIDTH * 0.40],
                        hAlign="LEFT")
        bracket.setStyle(TableStyle([
            ("SPAN", (1, 0), (1, n - 1)),
            ("SPAN", (2, 0), (2, n - 1)),
            ("VALIGN", (0, 0), (0, n - 1), "MIDDLE"),
            ("VALIGN", (1, 0), (1, n - 1), "MIDDLE"),
            ("VALIGN", (2, 0), (2, n - 1), "MIDDLE"),
            ("LINEBEFORE", (1, 0), (1, n - 1), 1.2, T.rl_hex(T.COLORS.ink_2)),
            ("LINEABOVE", (1, 0), (1, 0), 1.0, T.rl_hex(T.COLORS.ink_2)),
            ("LINEBELOW", (1, n - 1), (1, n - 1), 1.0, T.rl_hex(T.COLORS.ink_2)),
            ("LEFTPADDING", (0, 0), (0, n - 1), 0),
            ("RIGHTPADDING", (0, 0), (0, n - 1), 6),
            ("LEFTPADDING", (1, 0), (1, n - 1), 0),
            ("RIGHTPADDING", (1, 0), (1, n - 1), 4),
            ("LEFTPADDING", (2, 0), (2, n - 1), 8),
            ("RIGHTPADDING", (2, 0), (2, n - 1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 1),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
        ]))
        parts.append(bracket)
        parts.append(Paragraph(_escape(f"Relationship: {rtype or '—'}"),
                               STYLES["caption"]))
        bl = basis_line(data.get("basis"))
        if bl:
            parts.append(bl)
        return parts
    if data.get("summary"):
        parts.append(paragraph(data["summary"], "body"))
    kv = [("Relationship", rtype), ("Root cause state", M.human_label(state))]
    kv = [(k, v) for k, v in kv if v]
    if cases:
        kv.append(("Affected cases", ", ".join(cases)))
    if kv:
        parts.append(_kv_table(kv))
    bl = basis_line(data.get("basis"))
    if bl:
        parts.append(bl)
    return parts


def _root_cause(data):
    parts = []
    state = data.get("state")
    confirmed = str(state or "").upper() == "CONFIRMED_ROOT_CAUSE"
    headline = M.human_label(state) or "Root cause"
    parts.append(_marked_head(Paragraph(_escape(headline), STYLES["discovery"]),
                              color="accent" if confirmed else "neutral"))
    if state:
        parts.append(Paragraph(_escape("Raw state: " + str(state)), STYLES["mono_small"]))
    if data.get("case_aliases"):
        parts.append(Paragraph(_escape("Affected cases: " + " ".join(data["case_aliases"])),
                               STYLES["mono_small"]))
    if data.get("detail"):
        parts.append(paragraph(data["detail"], "body"))
    bl = basis_line(data.get("basis"))
    if bl:
        parts.append(bl)
    return parts


def _attack_step(data):
    parts = []
    step = data.get("step") or {}
    parts.append(Paragraph(_escape(f"Step state: {data.get('state') or '—'}"),
                           STYLES["block_title"]))
    kv = [("Case", data.get("case_ref")), ("Finding", data.get("finding"))]
    kv = [x for x in kv if x[1]]
    if data.get("conservative_note"):
        kv.append(("Note", data["conservative_note"]))
    if kv:
        parts.append(_kv_table(kv))
    for kk in ("evidence_refs", "result_refs", "relationship_refs", "case_refs",
               "step_ref", "summary"):
        if kk in step and step[kk]:
            parts.append(paragraph(_escape(f"{kk}: {step[kk]}"), "caption"))
    return parts


def _consequence(data):
    parts = []
    if data.get("statement"):
        parts.append(paragraph(data["statement"], "body"))
    if data.get("case_aliases"):
        parts.append(basis_line(data["case_aliases"]))
    return parts


def _remediation(data):
    parts = []
    items = data.get("items") or []
    for item in items:
        block = []
        block.append(_marked_head(Paragraph(_escape(item.get("case_alias") or "CASE"),
                                            STYLES["state_line"])))
        kv = []
        if item.get("state") is not None:
            kv.append(("Validation state", M.human_label(item["state"])))
        kv.append(("Retest required", M.human_bool(item.get("retest_required"))))
        tiers = item.get("tiers") or []
        if tiers:
            kv.append(("Tier", " · ".join(M.human_label(t) for t in tiers)))
        block.append(_kv_table(kv))
        parts.append(KeepTogether(block))
    return parts


def _limitation(data):
    parts = []
    kind = data.get("kind")
    label = "VALIDATION LIMITATION" if (kind or "").lower() == "not_verified" else \
        (M.human_label(kind).upper() if kind else "LIMITATION")
    parts.append(Paragraph(label, STYLES["eyebrow"]))
    if data.get("detail"):
        parts.append(paragraph(data["detail"], "body"))
    if data.get("case_aliases"):
        parts.append(Paragraph(_escape("Affected: " + ", ".join(data["case_aliases"])),
                               STYLES["mono_small"]))
    if kind:
        parts.append(Paragraph(_escape(f"Raw kind: {kind}"), STYLES["caption"]))
    return parts


def _execution_record(data):
    parts = []
    label = M.human_label(data.get("command_kind")).upper() or "EXECUTED"
    parts.append(Paragraph(label, STYLES["code_block_title"]))
    parts.append(code_block(data.get("command") or ""))
    bl = basis_line(data.get("basis"))
    if bl:
        parts.append(bl)
    return parts


def _doc_identity(data):
    rows = [
        ("Composition ID", data.get("composition_id") or "—"),
        ("Session ID", data.get("session_id") or "—"),
        ("Engagement ID", data.get("engagement_id") or "—"),
        ("Composition schema", str(data.get("schema_version") or "—")),
        ("Generated at", data.get("generated_at") or "—"),
    ]
    return [Paragraph("DOCUMENT IDENTITY", STYLES["eyebrow"]), _kv_table(rows)]


class _SplittableAliasTable(Flowable):
    """Alias index table that fill-splits across a page boundary.

    The native ReportLab Table moves the whole table to the next page whenever all rows fit
    in the available strip (its split() returns [self]). For a short appendix index this
    leaves a mostly-empty final page. This flowable instead places as many rows as fit
    (header + at least one data row), repeats the header on the continuation, keeps every
    row intact, and never clips. It only moves the entire table when even header + one row
    cannot fit."""
    def __init__(self, rows, col_widths, style_cmds, repeat=1):
        super().__init__()
        self._rows = rows
        self._col_widths = list(col_widths)
        self._style = list(style_cmds)
        self._repeat = repeat
        self._measured = None
        self.width = sum(self._col_widths)
        self.height = 0

    def _make(self, rows):
        t = Table(rows, colWidths=self._col_widths, repeatRows=self._repeat, hAlign="LEFT")
        t.setStyle(TableStyle(self._style))
        return t

    def _measure(self, availWidth):
        if self._measured is None:
            probe = self._make(self._rows)
            w, h = probe.wrap(availWidth, 10 ** 7)
            self.width = w
            self.height = h
            self._measured = probe
        return self._measured

    def wrap(self, availWidth, availHeight):
        self._measure(availWidth)
        return self.width, self.height

    def draw(self):
        probe = self._measure(self.width)
        if probe is not None:
            probe.drawOn(self.canv, 0, 0)

    def split(self, availWidth, availHeight):
        probe = self._measure(availWidth)
        heights = getattr(probe, "_rowHeights", None)
        if not heights or len(heights) <= self._repeat:
            return []
        header_h = sum(heights[:self._repeat])
        n_data = len(self._rows) - self._repeat
        first = heights[self._repeat]
        if header_h + first > availHeight:
            return []  # header + one row cannot fit: move everything, never clip
        acc = header_h
        k = 0
        while k < n_data and acc + heights[self._repeat + k] <= availHeight:
            acc += heights[self._repeat + k]
            k += 1
        if k >= n_data:
            return []  # whole table fits: normal single-page flow
        first_rows = self._rows[:self._repeat + k]
        tail = [list(r) for r in self._rows[:self._repeat]] + \
            list(self._rows[self._repeat + k:])
        return [self._make(first_rows), self._make(tail)]


def _alias_index(data):
    rows = data.get("rows") or []
    # The label intentionally does NOT keep-with-next: the fill-splitting table must be able
    # to split on its own when a mostly-empty appendix page would otherwise be produced.
    label_style = "eyebrow_flow"
    if not rows:
        return [Paragraph("TRACEABILITY INDEX", STYLES[label_style]),
                paragraph("No references were recorded in this projection.", "body")]
    header = ["Alias", "Type", "Full reference"]
    trows = []
    for alias, typ, ref in rows:
        trows.append([Paragraph(_escape(alias), STYLES["mono_small"]),
                      Paragraph(_escape(typ), STYLES["table"]),
                      Paragraph(_escape(ref), STYLES["mono_small"])])
    widths = [T.BODY_WIDTH * 0.14, T.BODY_WIDTH * 0.16, T.BODY_WIDTH * 0.70]
    data_t = [[Paragraph(_escape(c), STYLES["table_header"]) for c in header]] + trows
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), T.rl_hex(T.COLORS.surface_alt)),
        ("BOX", (0, 0), (-1, -1), 0.5, T.rl_hex(T.COLORS.line)),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, T.rl_hex(T.COLORS.line)),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]
    return [Paragraph("TRACEABILITY INDEX", STYLES[label_style]),
            _SplittableAliasTable(data_t, widths, style_cmds)]


def _timeline(data):
    label = data.get("label") or "EVENT"
    primary = data.get("primary")
    ts = data.get("timestamp")
    meta = data.get("meta") or []
    negative = data.get("marker") == "negative"
    bar = T.rl_color("accent") if negative else T.rl_color("ink_2")
    cells = []
    head_txt = (label + (f": {primary}" if primary is not None else ""))
    cells.append(Paragraph(_escape(head_txt), STYLES["timeline_head"]))
    if meta:
        cells.append(Paragraph(
            _escape("  ·  ".join(f"{k}: {v}" for k, v in meta)),
            STYLES["meta_caption"]))
    foot = []
    if ts:
        foot.append(ts)
    if data.get("asset"):
        foot.append("Target: " + str(data["asset"]))
    if foot:
        cells.append(Paragraph(_escape("  ·  ".join(foot)), STYLES["caption"]))
    bl = basis_line(data.get("aliases"))
    if bl:
        cells.append(bl)
    t = Table([[cells]], colWidths=[T.BODY_WIDTH], hAlign="LEFT")
    t.setStyle(TableStyle([
        ("LINEBEFORE", (0, 0), (-1, -1), 2, bar),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOX", (0, 0), (-1, -1), 0, T.rl_hex(T.COLORS.white)),
    ]))
    return [t]


def _cover_flowables(data):
    parts = []
    parts.append(Paragraph("AEGIS  /  SECURITY ASSESSMENT", STYLES["eyebrow"]))
    parts.append(Spacer(1, T.SPACE_XS))
    parts.append(Paragraph("Security Assessment Report", STYLES["display"]))
    top = Table([[""]], colWidths=[T.BODY_WIDTH * 0.5])
    top.setStyle(TableStyle([
        ("LINEBELOW", (0, 0), (-1, -1), 1.5, T.rl_hex(T.COLORS.ink)),
    ]))
    parts.append(top)
    parts.append(Spacer(1, T.SPACE_XL))
    scope = data.get("asset_scope") or {}
    kv = []
    for key in ("target", "scope"):
        if scope.get(key) is not None:
            kv.append((key.title(), _vc(scope[key])))
    if not kv:
        desc = scope.get("description") or scope.get("assets")
        if desc is not None:
            kv.append(("Scope", _vc(desc)))
    if kv:
        parts.append(_kv_table(kv, [T.BODY_WIDTH * 0.22, T.BODY_WIDTH * 0.78]))
        parts.append(Spacer(1, T.SPACE_M))
    if data.get("posture"):
        parts.append(_marked_head(Paragraph(
            _escape(M.human_label(data.get("posture"))), STYLES["state_line"])))
    if data.get("generated_at"):
        parts.append(Paragraph(_escape("Assessment date: " + str(data["generated_at"])),
                               STYLES["caption"]))
    if data.get("report_id"):
        parts.append(Paragraph(_escape("Report " + str(data["report_id"])),
                               STYLES["metadata"]))
    return parts


def _image_flowables(data):
    """Place an image fitted to the safe box (never clipped, never stretched wider than
    BODY_WIDTH). The frozen composition schema v1 carries no image blocks; this capability
    guards the backend against future evidence images."""
    from reportlab.platypus import Image
    path = data.get("path")
    if not path:
        return []
    img = Image(path)
    iw, ih = img.imageWidth, img.imageHeight
    if not iw or not ih:
        return []
    max_w = T.BODY_WIDTH
    max_h = T.BODY_BOTTOM - T.BODY_TOP
    scale = min(max_w / iw, max_h / ih)
    if scale < 1.0:
        iw, ih = iw * scale, ih * scale
    img.drawWidth = iw
    img.drawHeight = ih
    img.hAlign = "LEFT"
    parts = [img]
    if data.get("caption"):
        parts.append(Paragraph(_escape(data["caption"]), STYLES["caption"]))
    return parts


def ref_list_component(refs):
    if not refs:
        return None
    text = " — ".join(_escape(r) for r in refs)
    return Paragraph(text, STYLES["mono_small"])


def component_to_flowables(comp):
    """Map one RenderComponent to ReportLab flowables. Returns a list (possibly empty)."""
    kind = comp.kind
    data = comp.data
    if kind == M.K_COVER:
        return _cover_flowables(data)
    if kind == "image":
        return _image_flowables(data)
    if kind == M.K_POSTURE_EDITORIAL:
        return _posture_editorial(data)
    if kind == M.K_POSTURE:
        return _posture_compact(data)
    if kind == M.K_SCOPE:
        return _scope(data)
    if kind == M.K_EXEC_RISK:
        return _exec_risk(data)
    if kind == M.K_GOOD_NEWS:
        return _good_news(data)
    if kind == M.K_RISK_TABLE:
        return _risk_table(data)
    if kind == M.K_VERIFICATION_SUMMARY:
        return _verification_summary(data)
    if kind == M.K_VERIFICATION_ROW:
        return _verification_row(data)
    if kind == M.K_CASE_STATE:
        return _case_state(data)
    if kind == M.K_FINDING:
        return _finding(data)
    if kind == M.K_NEGATIVE:
        return _negative(data)
    if kind == M.K_SYSTEMIC:
        return _systemic(data)
    if kind == M.K_ROOT_CAUSE:
        return _root_cause(data)
    if kind == M.K_ATTACK_STEP:
        return _attack_step(data)
    if kind == M.K_CONSEQUENCE:
        return _consequence(data)
    if kind == M.K_REMEDIATION:
        return _remediation(data)
    if kind == M.K_LIMITATION:
        return _limitation(data)
    if kind == M.K_EXECUTION_RECORD:
        return _execution_record(data)
    if kind == M.K_DOC_IDENTITY:
        return _doc_identity(data)
    if kind == M.K_ALIAS_INDEX:
        return _alias_index(data)
    if kind == M.K_TIMELINE:
        return _timeline(data)
    if kind == M.K_HEADING:
        return [Paragraph(_escape(data.get("text", "")), STYLES["section_title"])]
    if kind == M.K_BLOCK_TITLE:
        return [Paragraph(_escape(data.get("text", "")), STYLES["block_title"])]
    if kind == M.K_BODY:
        text = data.get("text")
        if not text:
            return []
        return [paragraph(text, "body")]
    if kind == M.K_RUN:
        return [paragraph(_escape(str(data.get("text", ""))), "body")]
    if kind == M.K_KEY_VALUE:
        return [_kv_table(data.get("rows") or [])]
    if kind == M.K_SEV_TAG:
        return [severity_chip(data.get("label", "SEV"), data.get("severity", "info"))]
    if kind == M.K_TABLE:
        return [simple_table(data.get("header") or [], data.get("rows") or [],
                             data.get("widths"))]
    if kind == M.K_MONO:
        title = data.get("title") or data.get("command_kind")
        return [code_block(data.get("command") or "", title=title)]
    if kind == M.K_REF_LIST:
        fl = ref_list_component(data.get("refs") or ())
        return [fl] if fl else []
    if kind == M.K_TRACE_ROW:
        return [Paragraph(_escape(f"{data.get('kind')}  {data.get('ref')}"),
                          STYLES["mono_small"])]
    if kind == M.K_TOC:
        return [Paragraph(_escape(str(data.get("text", ""))), STYLES["toc_entry"])]
    if kind == M.K_GAP:
        return [Spacer(1, data.get("height", T.SPACE_S))]
    if kind == M.K_POSTURE_CHIP:
        return [Paragraph(_escape(str(data.get("posture") or "—")), STYLES["mono_small"])]
    return []


def add_section_heading(section):
    """The section heading component (bookmark + TOC)."""
    num = section.number
    text = f"{num}. {section.title}" if num else section.title
    return M.RenderComponent(M.K_HEADING, {"text": text}, section.basis_refs)