"""P6 report traceability: published reports link to machine evidence/case/proof.

Synthetic session in the pytest-isolated product store. No real user data is read.
"""
from fastapi.testclient import TestClient

from aegis import execution
from aegis.artifacts import REGISTRY as artifacts
from aegis.intel import evidence
from aegis.observability import audit
from aegis.web import server
from aegis.web.driver import REGISTRY


def _ready_session():
    sid, _ = REGISTRY.create("http://report-trace.test", owner="anonymous")
    session = REGISTRY.get(sid)
    session.state = "done"
    session.execution.state = execution.DONE
    session.data["findings"] = [{
        "name": "SQL Injection", "severity": "high",
        "matched_at": "http://report-trace.test/u?id=1",
        "source": "Nuclei", "evidence": "verbatim response body",
    }]
    session.data["risk"] = {"score": 7.5, "level": "high"}
    session.data["evidence"] = evidence.evidence_for_session(session)
    return sid, session


def test_report_generation_links_evidence_cases_and_artifact():
    audit.reset_cache()
    sid, session = _ready_session()
    evidence_id = session.data["evidence"]["evidence"][0]["id"]

    with TestClient(server.app) as client:
        response = client.post(f"/api/sessions/{sid}/report?fmt=pdf")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["evidence_refs"] == [evidence_id]
        assert body["case_refs"] == [f"case:{sid}:finding:0"]
        assert body["artifact"]["id"] == session.data["report"]["artifact"]

        manifest = artifacts.manifest(body["artifact"]["id"])
        assert f"evidence:{evidence_id}" in manifest["references"]
        assert f"case:{sid}:finding:0" in manifest["references"]
        assert manifest["origin"]["provider"] == "reporting"

        download = client.get(f"/api/reports/{body['name']}")
        assert download.status_code == 200
        assert download.content

    generated = [e for e in audit.entries()
                 if e["event"] == "report.generated" and e["subject"] == sid]
    assert generated and generated[-1]["outcome"] == "allowed"
    assert generated[-1]["fields"]["evidence_refs"] == 1
    downloaded = [e for e in audit.entries()
                  if e["event"] == "report.download" and e["subject"] == body["name"]]
    assert downloaded and downloaded[-1]["outcome"] == "allowed"
    assert audit.verify_chain() is True
