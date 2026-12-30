"""OR-2F PDFBackend: renders a RenderDocument into deterministic PDF bytes via ReportLab.

The backend is presentation-only. It maps flowables to pages, frames the document with
header/footer chrome, builds a printable TOC and PDF outline bookmarks. Output is
deterministic: the same RenderDocument always yields the same PDF bytes (no random IDs, no
wall-clock timestamps; document info carries no creation date).

Rendering is pure: it never writes to the real store. The caller (CLI/API) decides whether
the bytes are returned inline or persisted.
"""
import io

from reportlab.platypus import BaseDocTemplate

from aegis.rendering import layout as L
from aegis.rendering import model as M
from aegis.rendering.components import register_fonts
from aegis.rendering.layout import ReportDocTemplate


def render_pdf_bytes(doc):
    """Render a RenderDocument to PDF bytes. Deterministic for unchanged input."""
    register_fonts()
    story = L.build_story(doc)
    buf = io.BytesIO()
    template = ReportDocTemplate(
        buf,
        doc_id=doc.render_id,
        session_id=doc.session_id,
        report_id=doc.report_id,
        title=f"AEGIS Security Assessment — {doc.session_id}",
        pageCompression=None,
    )
    template.multiBuild(story)
    return buf.getvalue()


def render_pdf_bytes_for_composition(composition):
    """Convenience: map a frozen ReportComposition and render straight to PDF bytes."""
    doc = M.render_document(composition)
    return render_pdf_bytes(doc), doc