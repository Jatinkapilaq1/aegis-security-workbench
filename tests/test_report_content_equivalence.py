"""Report-content equivalence acceptance across generated formats.

The same recorded session is rendered through the real report API in PDF and XLSX.
For each format the test checks the on-disk file, both download paths, and a
format-neutral fact set: findings, evidence references, verification state and
provenance. DOCX is included only when a working writer is actually available; a
broken python-docx/lxml dependency is reported as a skip, never as a fake pass.
No tenancy module, protected store, external target or new deliverable PDF is used.
"""
import base64
import io
import re
import uuid
import zlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from aegis import execution
from aegis.intel import evidence as evidence_mod
from aegis.security import ratelimit as rate_mod
from aegis.web.driver import REGISTRY
from aegis.web.server import app
from config import settings


@pytest.fixture(autouse=True)
def _report_budget():
    was = settings.RL_REPORT_RATE
    settings.RL_REPORT_RATE = "1000/60"
    rate_mod.limiter.reset_for_tests()
    yield
    settings.RL_REPORT_RATE = was
    rate_mod.limiter.reset_for_tests()


def _token(prefix):
    return f"{prefix}{uuid.uuid4().hex[:10].upper()}"


def _docx_writer_available():
    """True only when a real DOCX writer can be instantiated in this interpreter."""
    try:
        from docx import Document
        Document()
        return True
    except Exception:
        return False


def _ready_session():
    token = _token("EQUIV")
    target = f"http://{token}.test"
    sid, _reused = REGISTRY.create(target, owner="anonymous")
    session = REGISTRY.get(sid)
    session.state = "done"
    session.execution.state = execution.DONE

    finding_name = f"Equivalence finding {token}"
    evidence_token = f"EVIDENCE{token}"
    findings = [{
        "name": finding_name,
        "severity": "medium",
        "source": "AEGIS Passive",
        "matched_at": f"{target}/location-{token}",
        "info": f"INFO{token}",
        "evidence": evidence_token,
        "template_id": "hd-equivalence",
    }]
    records, _seq, _capped = evidence_mod.capture_evidence(
        findings, sid, owner="anonymous", org_id=None,
        engine_statuses={"AEGIS Passive": "completed"})
    certificate = {
        "status": "PASS - all identified issues resolved",
        "engine": "completed",
        "verified": True,
        "completed": True,
        "verification_engine": "AEGIS Passive",
        "execution_id": f"equivalence-{token}",
        "target": target,
        "before": 1,
        "after": 0,
        "results": [{"template_id": "hd-equivalence", "resolved": True}],
    }
    records, updated = evidence_mod.mark_verification(
        records, f"finding:{sid}:0", "verified", actor="anonymous",
        certificate_ref=f"artifact:equivalence-{token}",
        certificate=certificate, sid=sid)
    assert updated is not None

    session.data.update({
        "findings": findings,
        "evidence": {"evidence": records},
        "certificate": certificate,
        "_evidence_observation_at": 0,  # no staleness window for this fixture
        "attack": {"narrative": f"ATTACK{token}", "steps": []},
        "risk": {"score": 1, "level": "low"},
        "engines": {"AEGIS Passive": "completed"},
        "engine_availability": {"nuclei": False},
        "engine_details": {"httpx": f"ENGINE{token}"},
        "enrichment": {"nvd": f"ENRICH{token}"},
        "browser_execution": {"state": "not-tested"},
        "assessment_scope": {"kind": f"SCOPE{token}-authorized-loopback-fixture"},
        "observations": [f"OBSERVATION{token}"],
    })
    return {
        "sid": sid,
        "token": token,
        "target": target,
        "finding_name": finding_name,
        "evidence_token": evidence_token,
        "evidence_ref": records[0]["id"],
        "location": f"{target}/location-{token}",
    }


def _generate(fmt):
    facts = _ready_session()
    with TestClient(app) as client:
        response = client.post(f"/api/sessions/{facts['sid']}/report?fmt={fmt}")
    assert response.status_code == 200, response.text
    body = response.json()
    path = Path(settings.PATHS["reports"]) / body["name"]
    assert path.is_file() and path.stat().st_size > 0

    with TestClient(app) as client:
        direct = client.get(body["download_url"])
        via_artifact = client.get(f"/api/artifacts/{body['artifact']['id']}")
    on_disk = path.read_bytes()
    assert direct.status_code == 200 and direct.content == on_disk
    assert via_artifact.status_code == 200 and via_artifact.content == on_disk
    return facts, on_disk


def _pdf_text(blob):
    """Extract ReportLab text literals from decompressed PDF content streams.

    This environment has no PyMuPDF/pypdf. The assertion tokens are unique ASCII,
    so raw content-stream text is sufficient and requires no new dependency.
    """
    chunks = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", blob, re.S):
        raw = match.group(1).rstrip(b"\r\n")
        filters = blob[max(0, match.start() - 220):match.start()]
        if b"ASCII85Decode" in filters:
            raw = base64.a85decode(raw, adobe=True)
        try:
            data = zlib.decompress(raw)
        except zlib.error:
            data = raw
        for literal in re.finditer(rb"\(((?:\\.|[^\\()])*)\)", data):
            value = re.sub(rb"\\([()\\])", rb"\1", literal.group(1))
            chunks.append(value.decode("latin-1", "replace"))
        for encoded in re.finditer(rb"<([0-9A-Fa-f\s]+)>\s*Tj", data):
            value = re.sub(rb"\s+", b"", encoded.group(1))
            try:
                chunks.append(bytes.fromhex(value.decode()).decode("latin-1", "replace"))
            except ValueError:
                pass
    return "\n".join(chunks)


def _xlsx_text(blob):
    wb = load_workbook(io.BytesIO(blob), data_only=True)
    rows = []
    for sheet in wb.worksheets:
        rows.extend(str(cell.value) for row in sheet.iter_rows() for cell in row
                    if cell.value is not None)
    return "\n".join(rows)


def _assert_shared_facts(text, facts):
    for key in ("target", "finding_name", "evidence_token", "evidence_ref",
                "location"):
        assert facts[key] in text, f"{key} missing from rendered report"
    assert "Verified" in text, "verification state missing from rendered report"
    for key in ("ENGINE", "ENRICH", "SCOPE"):
        assert any(line.startswith(key) for line in text.splitlines()), (
            f"{key} provenance token missing from rendered report")


def test_pdf_and_xlsx_share_findings_evidence_verification_and_provenance():
    pdf_facts, pdf_blob = _generate("pdf")
    _assert_shared_facts(_pdf_text(pdf_blob), pdf_facts)

    xlsx_facts, xlsx_blob = _generate("excel")
    _assert_shared_facts(_xlsx_text(xlsx_blob), xlsx_facts)


def test_docx_content_equivalence_when_writer_is_available():
    if not _docx_writer_available():
        pytest.skip(
            "DOCX writer unavailable: python-docx/lxml cannot load on this "
            "interpreter; no dependency install is permitted")
    facts, blob = _generate("docx")
    from zipfile import ZipFile
    from xml.etree import ElementTree
    with ZipFile(io.BytesIO(blob)) as archive:
        root = ElementTree.fromstring(archive.read("word/document.xml"))
    text = "\n".join(node.text or "" for node in root.iter()
                     if node.tag.endswith("}t"))
    _assert_shared_facts(text, facts)
