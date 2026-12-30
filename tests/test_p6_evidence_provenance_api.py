"""P6 provenance read surface: the evidence API must expose a server-computed verdict.

The workspace renders integrity/verification/custody state, so the API is the only
place that may decide whether a record is intact. These tests assert that (a) the
annotation is present and true for an untouched record, (b) tampering is reported as
tampering rather than trusted, and (c) the annotation never mutates the stored record.
"""
import uuid

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis.intel import evidence as evidence_mod
from aegis.web.driver import REGISTRY
from aegis.web.server import app


@pytest.fixture(autouse=True)
def _investigate_on():
    was = settings.FEATURE_INVESTIGATE
    settings.FEATURE_INVESTIGATE = True
    yield
    settings.FEATURE_INVESTIGATE = was


def _finding():
    return {"name": "SQL Injection", "severity": "high",
            "matched_at": "https://t.test/u", "source": "Nuclei",
            "evidence": "sqli"}


def _scan_session():
    sid, _ = REGISTRY.create(f"http://prov-{uuid.uuid4().hex}.test")
    session = REGISTRY.get(sid)
    session.emit_data("findings", [_finding()])
    return sid, session


def test_endpoint_annotates_intact_record_and_leaves_store_untouched():
    sid, session = _scan_session()
    with TestClient(app) as client:
        body = client.get(f"/api/sessions/{sid}/evidence").json()

    rec = body["evidence"][0]
    prov = rec["provenance_check"]
    assert prov["integrity_ok"] is True
    assert prov["custody_ok"] is True
    assert prov["custody_entries"] >= 1
    assert prov["latest_event"] == "captured"
    assert prov["algorithm"] == "sha256"
    assert len(prov["digest"]) == 64
    assert rec["verification_state"] == "unverified"

    # The annotation is a read-surface view only: the persisted record stays canonical.
    stored = session.data["evidence"]["evidence"][0]
    assert "provenance_check" not in stored


def test_tampered_payload_is_reported_as_broken_not_trusted():
    sid, session = _scan_session()
    session.data["evidence"]["evidence"][0]["raw"] = "tampered payload"

    with TestClient(app) as client:
        body = client.get(f"/api/sessions/{sid}/evidence").json()

    prov = body["evidence"][0]["provenance_check"]
    assert prov["integrity_ok"] is False
    assert prov["custody_ok"] is False
    # The record is still returned (evidence is never silently dropped), just flagged.
    assert body["evidence"][0]["raw"] == "tampered payload"


def test_verification_state_and_custody_growth_are_visible():
    sid, session = _scan_session()
    records = session.data["evidence"]["evidence"]
    cert = {
        "status": "PASS - all identified issues resolved",
        "engine": "completed", "verified": True, "completed": True,
        "target": session.target,
        "results": [{"template_id": "hd", "resolved": True}],
    }
    session.data["certificate"] = cert
    updated, rec = evidence_mod.mark_verification(
        records, f"finding:{sid}:0", "verified", actor="analyst",
        certificate_ref="verification_certificate:v1",
        certificate=cert, sid=sid)
    assert rec is not None
    session.data["evidence"]["evidence"] = updated

    with TestClient(app) as client:
        body = client.get(f"/api/sessions/{sid}/evidence").json()

    item = body["evidence"][0]
    assert item["verification_state"] == "verified"
    assert item["verification"]["actor"] == "analyst"
    prov = item["provenance_check"]
    assert prov["custody_entries"] == 2
    assert prov["latest_event"] == "verification"
    assert prov["latest_actor"] == "analyst"
    assert prov["integrity_ok"] is True
    assert prov["custody_ok"] is True
    assert prov["claim_ok"] is True
