"""OR-2F CLI: render a frozen ReportComposition to a deterministic client PDF.

Uses the EXACT same renderer as the API (aegis/rendering → ReportLab); there is no second
semantic path. Presentation-only: the renderer copies the frozen composition verbatim and
only lays it out. Golden PDFs produced for visual review should be written to a QA/temp
directory - never to the real product store.

Usage:
    python tools/render_report.py --session <sid> --output <path.pdf> [--diag]
"""
import argparse
import sys

sys.path.insert(0, "")

from config import settings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Render a session's report PDF (OR-2F).")
    parser.add_argument("--session", "-s", required=True, help="Assessment session id")
    parser.add_argument("--output", "-o", required=True, help="Output PDF path")
    parser.add_argument("--diag", action="store_true",
                        help="Print layout diagnostics for the rendered PDF")
    args = parser.parse_args(argv)

    settings.FEATURE_REPORT_COMPOSITION = True
    settings.FEATURE_ENGAGEMENT = True
    settings.FEATURE_CASES = True
    settings.FEATURE_INVESTIGATE = True

    from aegis.web.driver import REGISTRY
    from aegis.reporting import composition as rc
    from aegis.rendering import pdf as renderer
    from aegis.rendering import layout as L

    session = REGISTRY.get(args.session)
    if session is None:
        print(f"error: no session {args.session}", file=sys.stderr)
        return 1
    composition = rc.build_report_composition(session)
    pdf_bytes, render_doc = renderer.render_pdf_bytes_for_composition(composition)
    with open(args.output, "wb") as fh:
        fh.write(pdf_bytes)
    print(f"wrote {args.output} ({len(pdf_bytes)} bytes) render_id={render_doc.render_id}")
    if args.diag:
        diag = L.pdf_diagnostics(pdf_bytes)
        for k, v in diag.items():
            print(f"  {k}={v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())