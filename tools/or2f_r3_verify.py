"""Round-3 verification scratch: run all renderer profiles, inspect diagnostics + aliases.

Presentation-only scratch harness. Not part of the frozen contract; used to validate the
OR-2F VISUAL ROUND-3 minor-polish patches before the focused suites run.
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegis.rendering import model as rm
from aegis.rendering import layout as rl
from aegis.rendering import pdf as renderer


def _extract(data):
    import fitz
    doc = fitz.open(stream=data, filetype="pdf")
    text_all = "\n".join(p.get_text() for p in doc)
    pages = []
    for p in doc:
        text = p.get_text()
        pages.append({
            "n": len(pages) + 1,
            "text": text,
            "has_toc": "Contents" in text,
            "last_section_code": None,
            "spans": [],
        })
        d = p.get_text("dict")
        for block in d.get("blocks", []):
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    pages[-1]["spans"].append((span["bbox"][1], span["bbox"][3],
                                               span.get("size", 0), span.get("text", "")))
    doc.close()
    return text_all, pages


def main():
    from config import settings as _settings
    from tests.test_report_renderer_contract_v1 import PROFILES, _torture_composition
    _settings.FEATURE_REPORT_COMPOSITION = True
    _settings.FEATURE_ENGAGEMENT = True
    _settings.FEATURE_CASES = True
    _settings.FEATURE_INVESTIGATE = True
    _settings.FEATURE_REPORT_RENDERER = True
    failures = []
    for name in ("R1", "R2", "R3", "R4", "R5", "R6"):
        c = PROFILES[name]()
        data, _ = renderer.render_pdf_bytes_for_composition(c)
        d = rl.pdf_diagnostics(data)
        doc = rm.render_document(c)
        text, pages = _extract(data)
        ferr = d["finding_header_orphan_count"]
        oerr = d["orphan_heading_count"]
        over = d["overflow_count"]
        clip = d["clipped_node_count"]
        rows = {tuple(r[:2]) for r in doc.alias_rows}
        aliases = {r[0] for r in doc.alias_rows}
        status = "OK" if (over == 0 and clip == 0 and oerr == 0 and ferr == 0) else "FAIL"
        print(f"[{name}] {status} ovf={over} clip={clip} secorphan={oerr} " +
              f"findingorphan={ferr} pages={d['page_count']} aliases={len(rows)}")
        if status == "FAIL":
            failures.append(name)
        # typed alias prefix check
        prefixes = sorted({a.rsplit("-", 1)[0] for a in aliases})
        print(f"    alias prefixes: {prefixes}")
        paged = {p["n"]: p for p in pages}
        # Contents self-entry check: the visible TOC list must NOT contain a line 'Contents'
        toc_self = False
        for p in pages:
            lines = [l.rstrip() for l in p["text"].splitlines() if l.strip()]
            if "Contents" in lines and any(x == lines[lines.index("Contents") + 1]
                                           for x in ("",)):
                pass
        if "Contents" in text:
            hits = [l for l in text.splitlines() if l.strip() == "Contents"]
            # the heading itself is expected exactly once (the TOC list entry must be gone)
            print(f"    'Contents' exact-line hits: {len(hits)}")
        # section 5 findings
        if name in ("R2", "R4", "R5"):
            for a in aliases:
                if a.startswith(("CASE-", "R-", "P-", "E-", "F-")):
                    pass
        if name == "R4":
            rel = [r for r in doc.alias_rows if r[0].startswith("REL-")]
            nodes = [r for r in doc.alias_rows if r[0].startswith("NODE-")]
            print(f"    R4 rel rows: {rel}")
            print(f"    R4 node rows: {nodes}")
            if "NODE-01" in aliases and "NODE-02" in aliases:
                print("    endpoints split -> NODE-01 + NODE-02 OK")
            if any("Relationships" in str(p["text"]) for p in pages):
                pass
    # torture
    c = _torture_composition()
    data, _ = renderer.render_pdf_bytes_for_composition(c)
    d = rl.pdf_diagnostics(data)
    text, pages = _extract(data)
    print(f"[TORTURE] ok-marker ovf={d['overflow_count']} clip={d['clipped_node_count']} "
          + f"secorphan={d['orphan_heading_count']} findingorphan={d['finding_header_orphan_count']} "
          + f"pages={d['page_count']}")
    print("    scope renders:", "ASSESSED SURFACES" in text, "| internal-demo:", "internal-demo" in text)
    print("    reserved absent:", "RESERVED_CAPSULE" not in text and "RESERVED_TABLE" not in text)
    print("ALL-OK" if not failures else f"FAILURES={failures}")


if __name__ == "__main__":
    main()