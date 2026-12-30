"""OR-2F premium PDF rendering layer.

Consumes the frozen OR-2E ``ReportComposition`` and produces a deterministic, evidence-first,
presentation-only client PDF via:
    ReportComposition -> PresentationMapper -> RenderDocument -> LayoutEngine
                      -> PDFBackend -> PDF bytes

Golden rule: this package is presentation-only. It NEVER decides severity, priority,
posture, exploitability, root cause, attack path, verification, negative intelligence,
remediation order, or claim strength. Every semantic literal is copied verbatim from the
frozen composition.
"""
from aegis.rendering import model, theme, components, layout, pdf  # noqa: F401

RENDER_SCHEMA_VERSION = model.RENDER_SCHEMA_VERSION
render_document = model.render_document
render_pdf_bytes = pdf.render_pdf_bytes


def render_bytes(composition):
    """Render a frozen ReportComposition to PDF bytes (deterministic)."""
    return pdf.render_pdf_bytes_for_composition(composition)[0]