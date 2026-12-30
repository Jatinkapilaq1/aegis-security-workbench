"""P17-03 - the legacy compliance path must not publish a verdict.

Bounded checklist: `docs/fabric_phase_17_compliance_intelligence_status.md` §10,
written before this change. The defect it covers: `map_findings` set
`NON-COMPLIANT` unconditionally from keyword matching over finding text, with no
evidence reference, authority ceiling, record id or timestamp, and published that
verdict on five reachable surfaces.

Two corrections were allowed by §10.1 - reuse the verified boundary, or emit an
explicit unavailable/unverified result. Nothing in this file asserts that a
control is or is not satisfied; it asserts only that the product does not claim
to know.
"""
import pathlib
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

try:
    import fitz  # PyMuPDF
except Exception:  # pragma: no cover
    fitz = None

from aegis.compliance import (
    MAPPING_BASIS,
    MAPPING_LIMITATION,
    MAPPING_STATUS,
    affected_frameworks,
    map_findings,
    narrative,
    summary_counts,
)
from aegis.reporting import report as report_mod

# §8.1's probe: a finding whose text reports a security header as PRESENT. Before
# P17-03 this produced NON-COMPLIANT for five controls across three frameworks.
PROBE_FINDING = {
    "name": "Strict-Transport-Security header present",
    "info": "Strict-Transport-Security is present with max-age=31536000",
    "tags": ["security-header", "hsts"],
    "severity": "info",
}

# Broad enough to reach every category branch, so a verdict cannot hide in a
# category the probe happens not to hit.
FINDINGS = [
    PROBE_FINDING,
    {"name": "SQL injection in search parameter", "info": "' AND 1=1",
     "tags": ["sqli"], "severity": "high"},
    {"name": "Default credentials on admin login", "info": "admin/admin worked",
     "tags": ["default-login"], "severity": "critical"},
    {"name": "Apache 2.4.49 path traversal", "info": "CVE-2021-41773",
     "tags": ["cve"], "severity": "critical"},
    {"name": "Server version disclosed in error page",
     "info": "Server: nginx/1.18.0", "tags": ["disclosure"], "severity": "low"},
    {"name": "Open redirect via next parameter", "info": "?next=http://evil",
     "tags": ["redirect"], "severity": "medium"},
    {"name": "Something we cannot categorise at all",
     "info": "no matching keyword anywhere", "tags": [], "severity": "info"},
]

VERDICTS = {"NON-COMPLIANT", "COMPLIANT", "PASS", "FAIL"}


def _all_rows(mappings):
    return [c for m in mappings for c in m["controls"]]


# ---------------------------------------------------------------------------
# S0 - the mapper itself
# ---------------------------------------------------------------------------

def test_probe_finding_no_longer_produces_a_verdict():
    mappings = map_findings([PROBE_FINDING])
    rows = _all_rows(mappings)
    assert rows, "the probe still maps to controls"
    assert len(rows) == 5
    assert {c["framework"] for c in rows} == {"iso27001", "soc2", "gdpr"}
    assert {c["status"] for c in rows} == {MAPPING_STATUS}
    assert not any(c["status"] in VERDICTS for c in rows)


def test_no_category_ever_produces_a_verdict():
    rows = _all_rows(map_findings(FINDINGS))
    assert rows
    assert not any(c["status"] in VERDICTS for c in rows), sorted(
        {c["status"] for c in rows} - VERDICTS)
    assert {c["status"] for c in rows} == {MAPPING_STATUS}


def test_every_row_states_how_it_was_derived():
    rows = _all_rows(map_findings(FINDINGS))
    assert {c.get("basis") for c in rows} == {MAPPING_BASIS}


def test_every_mapping_carries_the_limitation():
    for m in map_findings(FINDINGS):
        assert m["limitation"] == MAPPING_LIMITATION
        assert "No control was assessed" in m["limitation"]
        assert "not a compliance assessment" in m["limitation"]


def test_the_status_is_explicitly_unknown_not_silently_absent():
    rows = _all_rows(map_findings(FINDINGS))
    for c in rows:
        assert c["status"]
        assert c["status"] == "UNVERIFIED"
        assert "unknown" in MAPPING_LIMITATION


def test_summary_counts_still_count_everything_they_are_asked_to():
    counts = summary_counts(map_findings(FINDINGS))
    assert counts == {"iso27001": 11, "soc2": 10, "gdpr": 7}
    assert sum(counts.values()) == len(_all_rows(map_findings(FINDINGS)))


def test_affected_frameworks_is_unchanged_by_the_correction():
    assert affected_frameworks(map_findings(FINDINGS)) == ["gdpr", "iso27001",
                                                           "soc2"]


# ---------------------------------------------------------------------------
# The narrative must not manufacture a verdict in prose (S5)
# ---------------------------------------------------------------------------

def test_narrative_prompt_forbids_a_compliance_claim(monkeypatch):
    captured = {}

    class _StubLLM:
        def chat(self, system, user, max_tokens=0):
            captured["system"] = system
            captured["user"] = user
            return "summary"

    import aegis.compliance as compliance_mod
    monkeypatch.setattr(compliance_mod, "LLM", _StubLLM)
    out = narrative(map_findings(FINDINGS), {"probability": 40})

    assert out == "summary"
    assert "compliance-gap" not in captured["system"]
    assert "Do not state or imply" in captured["system"]
    assert "no control has been assessed" in captured["system"]
    assert "which frameworks are affected, why" not in captured["system"]
    # The limitation travels with the text the user actually reads.
    assert MAPPING_LIMITATION in captured["user"]


# ---------------------------------------------------------------------------
# S1-S3 - the three report surfaces
# ---------------------------------------------------------------------------

def _report_args(compliance):
    # `source` is what the engine-coverage section sorts on; without it the report
    # cannot be built at all, so the fixtures carry it explicitly.
    findings = [dict(f, source=f.get("source") or "test-engine") for f in FINDINGS]
    return dict(
        target="http://127.0.0.1:8123",
        fingerprint={"final_url": "http://127.0.0.1:8123", "title": None,
                     "products": []},
        findings=findings,
        attack_path={},
        risk={"probability": 40, "drivers": []},
        narrative="",
        compliance=compliance,
        fixes=[],
        observations=[],
    )


@pytest.fixture
def compliance():
    return map_findings(FINDINGS)


def _built(tmp_path, monkeypatch, compliance, fmt):
    monkeypatch.setitem(report_mod.settings.PATHS, "reports", tmp_path)
    return pathlib.Path(report_mod.build(fmt=fmt, **_report_args(compliance)))


@pytest.mark.skipif(fitz is None, reason="PyMuPDF not available")
def test_pdf_states_that_no_control_was_assessed(tmp_path, monkeypatch, compliance):
    path = _built(tmp_path, monkeypatch, compliance, "pdf")
    doc = fitz.open(path)
    text = "\n".join(page.get_text() for page in doc)
    assert "NON-COMPLIANT" not in text
    assert "No control was assessed" in text
    assert "candidate grouping of findings" in text
    assert "not a compliance assessment" in text
    assert "UNVERIFIED" in text
    for cid in ("A.8.28", "CC7.2", "Art 32"):
        assert cid in text


def test_docx_carries_the_limitation_before_the_table(tmp_path, monkeypatch,
                                                      compliance):
    from docx import Document
    path = _built(tmp_path, monkeypatch, compliance, "docx")
    doc = Document(str(path))
    paragraphs = [p.text for p in doc.paragraphs]
    idx = next(i for i, t in enumerate(paragraphs)
               if "No control was assessed" in t)
    assert MAPPING_LIMITATION in paragraphs[idx]
    # The limitation precedes the mapping, not appended after it.
    assert any("Candidate-mapped" in t or "candidate" in t.lower()
               for t in paragraphs[max(0, idx - 2):idx + 1])

    statuses = []
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                statuses.append(cell.text)
    assert "NON-COMPLIANT" not in statuses
    assert "UNVERIFIED" in statuses


def test_xlsx_carries_the_limitation_as_the_first_row(tmp_path, monkeypatch,
                                                      compliance):
    from openpyxl import load_workbook
    path = _built(tmp_path, monkeypatch, compliance, "excel")
    wb = load_workbook(str(path))
    assert "Compliance" in wb.sheetnames
    ws = wb["Compliance"]
    first = ws.cell(row=1, column=1).value
    assert first
    assert "No control was assessed" in first
    assert MAPPING_LIMITATION in first

    header = [ws.cell(row=2, column=c).value for c in range(1, 5)]
    assert header == ["Finding", "Framework", "Control", "Status"]

    values = [cell.value for row in ws.iter_rows(min_row=3) for cell in row]
    assert "NON-COMPLIANT" not in values
    assert "UNVERIFIED" in values


def test_report_source_never_explains_a_verdict_it_cannot_emit():
    src = (REPO / "aegis" / "reporting" / "report.py").read_text(encoding="utf-8")
    assert "A status of NON-COMPLIANT means" not in src
    assert "status of NON-COMPLIANT means the control" not in src


# ---------------------------------------------------------------------------
# S4 - the compliance_matrix artifact and its registry entry
# ---------------------------------------------------------------------------

def _handle_compliance(findings):
    from aegis.commands import handlers

    class _Session:
        sid = "p17-03-session"
        data = {"findings": findings}

    class _Context:
        session = _Session()
        author = "tester"

    class _Artifacts:
        def __init__(self):
            self.payload = None

        def create(self, sid, atype, payload=None, author=None, **kw):
            self.payload = (sid, atype, payload)
            return {"id": f"{sid}:{atype}:v1"}

    class _Services:
        artifacts = _Artifacts()

    services = _Services()
    out = handlers.handle_compliance({}, _Context(), services)
    return out, services.artifacts.payload


def test_compliance_command_reports_unverified_not_gaps(monkeypatch):
    out, payload = _handle_compliance(FINDINGS)
    text = out["handler_text"]
    assert "Control gaps" not in text
    assert "Compliance mapping ready" not in text
    assert MAPPING_STATUS in text
    assert MAPPING_LIMITATION in text
    assert "no control was assessed" in text


def test_compliance_matrix_artifact_payload_carries_the_limitation(monkeypatch):
    _, (_, atype, payload) = _handle_compliance(FINDINGS)
    assert atype == "compliance_matrix"
    assert payload
    assert all(m["limitation"] == MAPPING_LIMITATION for m in payload)
    assert not any(c["status"] in VERDICTS for m in payload for c in m["controls"])


def test_compliance_matrix_registry_entry_states_no_assessment():
    from aegis.artifacts import ARTIFACT_META
    summary = ARTIFACT_META["compliance_matrix"]["summary"]
    assert "Findings mapped to ISO 27001" not in summary
    assert "No control was assessed" in summary
    assert "UNVERIFIED" in summary


# ---------------------------------------------------------------------------
# S5 - the CLI stage
# ---------------------------------------------------------------------------

def test_cli_stage_prints_the_limitation_and_no_gap_count(monkeypatch):
    from aegis import agent as agent_mod

    seen = []

    class _UI:
        def header(self, text):
            seen.append(("header", text))

        def info(self, text):
            seen.append(("info", str(text)))

        def warn(self, text):
            seen.append(("warn", str(text)))

    monkeypatch.setattr(agent_mod, "ui", _UI())
    monkeypatch.setattr(agent_mod, "narrative", lambda *a, **k: "llm summary")
    agent_mod._stage_compliance(map_findings(FINDINGS), {"probability": 40})

    headers = [t for kind, t in seen if kind == "header"]
    infos = "\n".join(t for kind, t in seen if kind in ("info", "warn"))
    assert any("unverified" in h for h in headers)
    assert "Control gaps" not in infos
    assert "compliance evidence" not in infos.lower()
    assert MAPPING_LIMITATION in infos
    assert "Controls mapped" in infos


def test_cli_stage_source_never_counts_gaps():
    src = (REPO / "aegis" / "agent.py").read_text(encoding="utf-8")
    assert "Control gaps:" not in src
    assert "Compliance controls affected" not in src
    assert "compliance-gap" not in src
    assert "Candidate control mappings (unverified)" in src
    assert "MAPPING_LIMITATION" in src


def test_handler_source_never_counts_gaps():
    src = (REPO / "aegis" / "commands" / "handlers.py").read_text(encoding="utf-8")
    assert "Control gaps" not in src


def test_stage_table_tracks_the_renamed_header():
    from aegis.web import bus
    assert "Candidate control mapping (unverified)" in bus.STAGE_TABLE
    assert "Compliance evidence" not in bus.STAGE_TABLE
    assert bus.STAGE_TABLE["Candidate control mapping (unverified)"] == "compliance"


# ---------------------------------------------------------------------------
# §10.4 - FEATURE_COMPLIANCE did not exist; the row was wrong
# ---------------------------------------------------------------------------

def test_inventory_no_longer_names_a_gate_that_does_not_exist():
    text = (REPO / "docs" / "product" / "03_CURRENT_AEGIS_CAPABILITY_INVENTORY.md") \
        .read_text(encoding="utf-8")
    rows = [line for line in text.splitlines()
            if line.startswith("| CUR-EXV-COMPLIANCE")]
    assert rows, "capability removed from the inventory?"
    # The capability table (line ~106) and the deployment-activation table (line
    # ~148) both start with this id; the gate is only claimed on the latter.
    assert not any("FEATURE_COMPLIANCE" in line for line in rows)
    gate = [line for line in rows if "always-on" in line or "DISABLED_BY_CONFIG" in line]
    assert len(gate) == 1, gate
    assert "DISABLED_BY_CONFIG" not in gate[0]
    assert "ENABLED" in gate[0]
    assert "ungated" in gate[0]


def test_no_feature_compliance_gate_was_introduced():
    for path in (REPO / "aegis").rglob("*.py"):
        src = path.read_text(encoding="utf-8", errors="replace")
        assert "FEATURE_COMPLIANCE" not in src, path


def test_no_surface_still_advertises_compliance_evidence():
    """Found while verifying §10.7, outside the §10.2 list: the promo block on the
    `compliance` intent told a prospective customer the product produces
    "compliance evidence", which nothing in it can produce."""
    for rel in ("aegis/promo/__init__.py", "aegis/agent.py",
                "aegis/commands/handlers.py"):
        src = (REPO / rel).read_text(encoding="utf-8")
        assert "compliance evidence" not in src, rel


# ---------------------------------------------------------------------------
# §10 - the checklist exists and precedes the fix
# ---------------------------------------------------------------------------

def test_the_bounded_checklist_was_recorded_with_all_five_surfaces():
    text = (REPO / "docs" / "fabric_phase_17_compliance_intelligence_status.md") \
        .read_text(encoding="utf-8")
    assert "## 10. P17-03 first bounded checklist" in text
    for surface in ("Web report endpoint", "DOCX report", "XLSX report",
                    "`compliance_matrix` artifact", "CLI narrative stage"):
        assert surface in text, surface
    assert "### 10.1 The rule the correction follows" in text
    assert "### 10.4 `FEATURE_COMPLIANCE`: gate against runtime" in text


# ---------------------------------------------------------------------------
# §10.8 - artifacts saved BEFORE the fix must not become a current verdict
#
# The mapper no longer emits NON-COMPLIANT, which says nothing about the JSON
# already on disk. A pre-fix payload is reproduced faithfully below - control-level
# `status`, no top-level status, no basis, no limitation - and every consumer is
# checked against it rather than against the current mapper's output.
# ---------------------------------------------------------------------------

#: Faithful pre-fix row: `git show c77cad9~1:aegis/compliance/__init__.py` appended
#: exactly this shape, and nothing else, to `controls`.
_LEGACY_ROW = [{
    "finding": {"name": "Strict-Transport-Security header present",
                "severity": "info"},
    "category": "misconfig",
    "controls": [{"framework": "iso27001", "control_id": "A.8.28",
                  "control_name": "Secure coding principles applied during development",
                  "status": "NON-COMPLIANT"},
                 {"framework": "soc2", "control_id": "CC7.2",
                  "control_name": "Monitor system components",
                  "status": "NON-COMPLIANT"}],
}]


def test_only_the_registry_and_the_certificate_loader_read_a_stored_payload():
    """§10.8: the enumerated readers. A new one would be a new verdict path."""
    readers = set()
    for path in sorted((REPO / "aegis").rglob("*.py")):
        for lineno, line in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if "load_payload(" in line:
                readers.add(path.relative_to(REPO).as_posix())
    assert readers == {"aegis/artifacts/__init__.py", "aegis/intel/casefile.py"}, readers

    # The one non-registry caller resolves certificates, and only certificates.
    casefile = (REPO / "aegis" / "intel" / "casefile.py").read_text(encoding="utf-8")
    assert casefile.count("_load_cert(") == 2  # the definition and one call
    assert "cert = _load_cert(session, verify_ref)" in casefile


def test_a_stored_pre_fix_payload_does_not_change_what_the_command_publishes(tmp_path):
    """A pre-fix file sitting in the registry cannot become the handler's answer."""
    from aegis.artifacts import ArtifactRegistry
    from aegis.commands import handlers

    reg = ArtifactRegistry(root=tmp_path)
    legacy = reg.create("p1703-stored", "compliance_matrix", _LEGACY_ROW,
                        author="pre-fix")
    assert reg.load_payload(legacy["id"]) == _LEGACY_ROW  # the old value is really there

    class _Session:
        sid = "p1703-stored"
        data = {"findings": [PROBE_FINDING]}

    class _Context:
        session = _Session()
        author = "tester"

    class _Services:
        artifacts = reg

    out = handlers.handle_compliance({}, _Context(), _Services())

    fresh = reg.load_payload("p1703-stored:compliance_matrix:v2")
    assert fresh, "the command did not write a new version"
    assert {c["status"] for m in fresh for c in m["controls"]} == {MAPPING_STATUS}
    assert not any(c["status"] in VERDICTS for m in fresh for c in m["controls"])
    assert MAPPING_LIMITATION in out["handler_text"]

    # History is not rewritten in place: the pre-fix file stays what it was.
    assert reg.load_payload(legacy["id"]) == _LEGACY_ROW


def test_the_report_never_reads_a_stored_compliance_artifact():
    """S1's input arrives from the caller's findings, not from stored JSON."""
    src = (REPO / "aegis" / "reporting" / "report.py").read_text(encoding="utf-8")
    for token in ("load_payload", "REGISTRY", "compliance_matrix",
                  "artifact_registry"):
        assert token not in src, token
    server = (REPO / "aegis" / "web" / "server.py").read_text(encoding="utf-8")
    assert "compliance = map_findings(findings)" in server


def test_the_manifest_of_a_stored_pre_fix_payload_states_no_verdict(tmp_path):
    """The listing a user sees carries no compliance verdict for a legacy file."""
    from aegis.artifacts import ArtifactRegistry

    reg = ArtifactRegistry(root=tmp_path)
    rec = reg.create("p1703-stored", "compliance_matrix", _LEGACY_ROW,
                     author="pre-fix")
    m = reg.manifest(rec["id"])

    # `status` on a manifest is the artifact lifecycle state, never a control state.
    assert m["status"] == "ready"
    assert m["status"] not in VERDICTS
    # preview is a 60-character truncation of the payload; for this row shape it
    # ends inside `finding`, so the control status is not reached (§10.8).
    assert "NON-COMPLIANT" not in m["preview"]
    assert "NON-COMPLIANT" not in m["summary"]


def test_the_frontend_fetches_payload_bodies_for_three_types_only():
    """No renderer opens a compliance payload, so none can print a legacy status."""
    src = (REPO / "aegis" / "web" / "static" / "js" / "main.js") \
        .read_text(encoding="utf-8")
    assert "compliance_matrix" not in src
    for atype in ("remediation_board", "verification_certificate", "fix_plan"):
        assert f"latest('{atype}')" in src, atype
    # ArtifactPanel opens a safe manifest-detail notification, never a payload body.
    panel = src[src.index("const artifactPanel"):]
    panel = panel[:panel.index("\n\n")]
    assert "api.artifact(" not in panel
