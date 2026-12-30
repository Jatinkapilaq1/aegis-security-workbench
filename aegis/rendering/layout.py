"""OR-2F LayoutEngine: turns a RenderDocument into a ReportLab story and applies layout
policy (page framing, headers/footers, keep-together, page breaks, bookmarks, TOC).

Presentation-only. The layout engine decides page geometry, spacing, breaks, hierarchy and
where a heading lands — never security meaning. Diagnostics (overflow/clipped/orphan/split/
unresolved) are computed from the rendered PDF bytes and are part of the contract (§43).
"""
from reportlab.platypus import PageBreak, Paragraph, KeepTogether
from reportlab.platypus.doctemplate import BaseDocTemplate, PageTemplate
from reportlab.platypus.frames import Frame
from reportlab.platypus.tableofcontents import TableOfContents
from reportlab.lib.units import mm

import re

from aegis.rendering import model as M
from aegis.rendering import theme as T
from aegis.rendering import components as C


def build_story(doc):
    """Build the full ReportLab story (flowables) for a RenderDocument, including cover,
    TOC, and every present section in canonical order. The TOC flows into the first section
    on the same page where space permits (no forced TOC-only page). Deterministic."""
    story = []
    cover_comp = None
    for sec in doc.sections:
        for comp in sec.components:
            if comp.kind == M.K_COVER:
                cover_comp = comp
                break
        if cover_comp is not None:
            break
    if cover_comp is not None:
        story.extend(C.component_to_flowables(cover_comp))
    story.append(PageBreak())
    story.append(_toc_heading())
    story.append(_toc())
    for sec in doc.sections:
        if sec.section_type in (M_SECTION_COVER,):
            continue
        story.extend(_section_flowables(sec))
    return story


M_SECTION_COVER = "cover_identity"


def _toc_heading():
    return C.paragraph("Contents", "section_title")


def _toc():
    toc = TableOfContents()
    toc.dotsMinLevel = 1
    assert toc.levelStyles, "reportlab TableOfContents requires default level styles"
    return toc


# ---------------------------------------------------------------------------
# Section rendering
# ---------------------------------------------------------------------------
def _section_flowables(sec):
    out = []
    heading = Paragraph(sec.number + ". " + sec.title if sec.number else sec.title,
                        C.STYLES["section_title"])
    # A section that carries findings must never strand its heading: the section heading
    # travels with the FIRST finding header group (banner + title + matched-at + first
    # status row). Later finding groups only bring their own header group (RF-039).
    finding_idx = next((i for i, c in enumerate(sec.components)
                        if c.kind == M.K_FINDING), None)
    if finding_idx is not None:
        flows = C.component_to_flowables(sec.components[finding_idx])
        group = [heading]
        if sec.subtitle:
            group.append(Paragraph(sec.subtitle, C.STYLES["subtitle"]))
        if flows and isinstance(flows[0], KeepTogether):
            group.extend(flows[0]._content)
            remainder = flows[1:]
        else:
            group.extend(flows or [])
            remainder = []
        out.append(KeepTogether(group))
        out.extend(remainder)
        out.append(_spacer(T.SPACE_S))
        for i, comp in enumerate(sec.components):
            if i == finding_idx or comp.kind == M.K_COVER:
                continue
            flows_i = C.component_to_flowables(comp)
            out.extend(flows_i)
            out.append(_spacer(T.SPACE_S))
        return out
    out.append(heading)
    if sec.subtitle:
        out.append(Paragraph(sec.subtitle, C.STYLES["subtitle"]))
    for comp in sec.components:
        if comp.kind == M.K_COVER:
            continue
        flows = C.component_to_flowables(comp)
        out.extend(flows)
        out.append(_spacer(T.SPACE_S))
    return out


def _spacer(h):
    from reportlab.platypus import Spacer
    return Spacer(1, h)


# ---------------------------------------------------------------------------
# ReportDocTemplate: page framing, header/footer, bookmarks, TOC notifications
# ---------------------------------------------------------------------------
class ReportDocTemplate(BaseDocTemplate):
    def __init__(self, filename, doc_id, session_id, title, report_id="", **kwargs):
        self._doc_id = doc_id
        self._session_id = session_id
        self._report_id = report_id
        self._title = title
        self._toc_entries = []
        super().__init__(filename, pagesize=(T.PAGE_W, T.PAGE_H),
                         leftMargin=T.MARGIN_LEFT, rightMargin=T.MARGIN_RIGHT,
                         topMargin=T.MARGIN_TOP, bottomMargin=T.MARGIN_BOTTOM,
                         title=title, author="AEGIS", subject="Security assessment report",
                         invariant=1,  # reproducible bytes: no clock-dependent PDF ID
                         **kwargs)
        frame = Frame(T.MARGIN_LEFT, T.MARGIN_BOTTOM,
                      T.PAGE_W - T.MARGIN_LEFT - T.MARGIN_RIGHT,
                      T.PAGE_H - T.MARGIN_TOP - T.MARGIN_BOTTOM,
                      id="body", leftPadding=0, rightPadding=0,
                      topPadding=0, bottomPadding=0)
        template = PageTemplate(id="main", frames=[frame], onPage=_draw_chrome)
        self.addPageTemplates([template])

    def afterFlowable(self, fl):
        if isinstance(fl, Paragraph):
            style = fl.style.name if fl.style else ""
            if style == "section_title":
                key = f"sec-{len(self._toc_entries)}"
                text = fl.getPlainText()
                self.canv.bookmarkPage(key)
                self.canv.addOutlineEntry(text, key, level=0, closed=False)
                # The visible Contents list must not list itself; the bookmark stays so the
                # outline still carries the Contents destination (RF-005).
                if text != "Contents":
                    self.notify("TOCEntry", (0, text, self.page))
                self._toc_entries.append(text)


def _draw_chrome(canvas, doc):
    """Header/footer chrome: restrained brand strip, short report id, page number. Never
    draws into the body frame."""
    canvas.saveState()
    # Header rule + brand wordmark
    y = T.PAGE_H - 16 * mm
    canvas.setStrokeColor(T.rl_hex(T.COLORS.line))
    canvas.setLineWidth(0.7)
    canvas.line(T.MARGIN_LEFT, y, T.PAGE_W - T.MARGIN_RIGHT, y)
    canvas.setFillColor(T.rl_hex(T.COLORS.ink))
    canvas.setFont(T.FONT_SANS_BOLD, 8)
    canvas.drawString(T.MARGIN_LEFT, y + 4, "AEGIS / SECURITY ASSESSMENT")
    # Short deterministic report id in the running header (never the full session UUID).
    short_id = getattr(doc, "_report_id", "") or ""
    # The cover page is quieter: no running short id in the header.
    cover = canvas.getPageNumber() == 1
    if short_id and not cover:
        canvas.setFillColor(T.rl_hex(T.COLORS.text_2))
        canvas.setFont(T.FONT_SANS, 8)
        canvas.drawRightString(T.PAGE_W - T.MARGIN_RIGHT, y + 4, short_id)
    # Footer: page number + identity
    fy = 12 * mm
    canvas.setStrokeColor(T.rl_hex(T.COLORS.line))
    canvas.setLineWidth(0.5)
    canvas.line(T.MARGIN_LEFT, fy + 6, T.PAGE_W - T.MARGIN_RIGHT, fy + 6)
    canvas.setFillColor(T.rl_hex(T.COLORS.text_2))
    canvas.setFont(T.FONT_SANS, 7.5)
    canvas.drawString(T.MARGIN_LEFT, fy, "AEGIS · Evidence-first assessment")
    page_no = canvas.getPageNumber()
    canvas.drawRightString(T.PAGE_W - T.MARGIN_RIGHT, fy, f"{page_no}")
    canvas.restoreState()


# ---------------------------------------------------------------------------
# Diagnostics (§43) — measured from the rendered PDF bytes (test-side + CLI)
# ---------------------------------------------------------------------------
def pdf_diagnostics(pdf_bytes, safe_margin=2.0):
    """Compute layout diagnostics from PDF bytes using PyMuPDF (only for measurement, never
    in the render path). Returns:
        overflow_count        text spans past the right/bottom safe box
        clipped_node_count    image/non-text boxes wider than the safe box
        orphan_heading_count  section headings with no following body line on the same page
        page_count            number of pages
        split_block_count     filled text-box rects cut at the page bottom edge
        unresolved_asset_count section headings without a matching outline/bookmark entry
        finding_header_orphan_count finding banners (``FINDING CASE-xx``) with no body on
                                   the same page (a finding header kept together never
                                   produces this)
    """
    import fitz  # lazy: diagnostics only
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    right_limit = T.BODY_RIGHT + safe_margin
    bottom_limit = T.BODY_BOTTOM + safe_margin
    code_bg_rgb = _rgb3(T.COLORS.code_bg)

    overflow = 0
    clipped = 0
    orphan = 0
    split_blocks = 0
    headings = []  # (page_idx, bbox_y0, text)
    finding_banners = []  # (page_idx, bbox_y0, text) -- FINDING CASE-xx headers
    page_count = len(doc)

    for pno, page in enumerate(doc):
        d = page.get_text("dict")
        for block in d.get("blocks", []):
            bx0, by0, bx1, by1 = block["bbox"]
            if block.get("type") == 1:  # image block
                if bx1 - bx0 > T.BODY_WIDTH + safe_margin:
                    clipped += 1
                continue
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    y0, y1 = span["bbox"][1], span["bbox"][3]
                    # Header/footer chrome lives outside the body band by design; only
                    # content inside the body band is measured for overflow.
                    if y1 < T.BODY_TOP or y0 > T.BODY_BOTTOM:
                        continue
                    s1 = span["bbox"][2]
                    s3 = y1
                    size = span.get("size", 0)
                    if s1 > right_limit or s3 > bottom_limit:
                        overflow += 1
                    txt = span.get("text", "")
                    # Section headings carry dynamic display numbering ("1. Executive ...").
                    # Finding titles, state lines and other large spans are body content, not
                    # sections, so they must not count toward heading diagnostics.
                    if 12.0 <= size <= 15.5 and re.match(r"^\d{1,2}\.\s", txt):
                        headings.append((pno, y0, txt))
                    if 13.5 <= size <= 15.5 and re.match(r"^FINDING\s+CASE-", txt):
                        finding_banners.append((pno, y0, txt))
        # Filled code-box fragments that end exactly at the frame bottom indicate a box
        # that had to split across pages (measured, not a failure condition).
        for dr in page.get_drawings():
            if (dr.get("fill") or (0, 0, 0))[:3] != code_bg_rgb:
                continue
            r = dr.get("rect")
            if r is not None and abs(r.y1 - T.BODY_BOTTOM) < 1.5:
                split_blocks += 1

    # Orphan headings: heading with no smaller (body) span following it on the same page.
    for pno, y0, _text in headings:
        has_following = False
        d = doc[pno].get_text("dict")
        for block in d.get("blocks", []):
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    if span["bbox"][1] > y0 + 1 and span.get("size", 0) < 12.4:
                        has_following = True
                        break
                if has_following:
                    break
            if has_following:
                break
        if not has_following and pno < page_count - 1:
            orphan += 1

    # Orphan finding headers: a "FINDING CASE-xx" banner with nothing below it on the page.
    finding_orphan = 0
    for pno, y0, _text in finding_banners:
        has_following = False
        d = doc[pno].get_text("dict")
        for block in d.get("blocks", []):
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    if span["bbox"][1] > y0 + 1 and span.get("size", 0) < 12.4:
                        has_following = True
                        break
                if has_following:
                    break
            if has_following:
                break
        if not has_following and pno < page_count - 1:
            finding_orphan += 1

    doc.close()
    return {
        "overflow_count": overflow,
        "clipped_node_count": clipped,
        "orphan_heading_count": orphan,
        "finding_header_orphan_count": finding_orphan,
        "page_count": page_count,
        "split_block_count": split_blocks,
        "unresolved_asset_count": _unresolved_assets(pdf_bytes, headings),
    }


def _rgb3(hex_color):
    h = hex_color.lstrip("#")
    if len(h) == 6:
        return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    return (0, 0, 0)


def _unresolved_assets(pdf_bytes, headings):
    """Section headings without a matching PDF outline/bookmark entry."""
    import fitz
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    outline_titles = set()
    for _lvl, title, _page in doc.get_toc() or []:
        outline_titles.add(title)
    doc.close()
    heading_titles = {t.strip() for _p, _y, t in headings}
    missing = [t for t in sorted(heading_titles) if t not in outline_titles]
    return len(missing)