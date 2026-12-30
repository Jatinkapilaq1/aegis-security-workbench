"""Round-3 page dump scratch: R4/R5/R2 page-by-page text + body spans, to eyeball patch
behaviour before the focused suites run. Presentation-only."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import settings as _settings
from aegis.rendering import pdf as renderer
from aegis.rendering import layout as rl
import fitz

_settings.FEATURE_REPORT_COMPOSITION = True
_settings.FEATURE_ENGAGEMENT = True
_settings.FEATURE_CASES = True
_settings.FEATURE_INVESTIGATE = True
_settings.FEATURE_REPORT_RENDERER = True


def dump(name):
    from tests.test_report_renderer_contract_v1 import PROFILES
    c = PROFILES[name]()
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    d = rl.pdf_diagnostics(data)
    doc = fitz.open(stream=data, filetype="pdf")
    print(f"\n===== {name} pages={doc.page_count} diag={d} =====")
    for pno in range(doc.page_count):
        page = doc[pno]
        text = page.get_text()
        dtxt = page.get_text("dict")
        spans = []
        for block in dtxt.get("blocks", []):
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    y0, y1 = span["bbox"][1], span["bbox"][3]
                    if y1 < 62 or y0 > 779.5:
                        continue
                    spans.append((round(y0, 1), round(y1, 1), span.get("size", 0),
                                  span.get("text", "")))
        lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
        print(f"\n--- page {pno + 1} ({len(lines)} lines, last body span y1={spans[-1][1] if spans else '-'}) ---")
        head = "\n".join(lines[:len(lines)])
        print(head[:3000])
    doc.close()


if __name__ == "__main__":
    for n in ("R5", "R4", "R2"):
        dump(n)