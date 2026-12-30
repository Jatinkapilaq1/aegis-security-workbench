"""Frontend contract for the P6 evidence provenance surface.

The browser must render the server-computed verdict verbatim. It must never claim an
integrity result it computed itself, and it must not hide a mismatch.
"""
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "aegis" / "web" / "static"


def test_evidence_panel_renders_server_computed_provenance():
    src = (STATIC / "js" / "evidence.js").read_text(encoding="utf-8")
    assert "provenance_check" in src
    assert "integrity_ok" in src
    assert "custody_ok" in src
    assert "integrity MISMATCH" in src
    assert "Custody ledger" in src
    assert "verification_state" in src
    # Verification is server-side: no browser hashing / crypto usage.
    assert "crypto.subtle" not in src
    assert "SHA-256" not in src


def test_evidence_provenance_styles_exist():
    css = (STATIC / "css" / "workspace.css").read_text(encoding="utf-8")
    for selector in (".evidence-prov", ".evidence-custody", ".evidence-custody-line"):
        assert selector in css, selector
