"""P6: only a real verification run moves evidence verification_state.

Synthetic session/artifacts only. The verification engine is stubbed at the scanner
boundary so no network or external binary is required.
"""
import uuid

import pytest

from config import settings
from aegis.artifacts import ArtifactRegistry
from aegis.commands.handlers import Services, handle_fix, handle_verify
from aegis.context import Context
from aegis.conversation import TurnWorker
from aegis.intel import evidence
from aegis.intel import scanner as scanner_mod
from aegis.web.driver import REGISTRY


def _findings(n=2):
    return [
        {"template_id": f"tid-{i}", "name": f"Finding {i}", "severity": "high",
         "matched_at": f"/x{i}", "source": "Nuclei",
         "info": "detected sql injection", "evidence": f"verbatim body {i}"}
        for i in range(n)
    ]


@pytest.fixture
def remediate_on(monkeypatch):
    was = settings.FEATURE_REMEDIATE
    monkeypatch.setattr(settings, "FEATURE_REMEDIATE", True)
    yield
    settings.FEATURE_REMEDIATE = was


@pytest.fixture
def services(tmp_path):
    return Services(registry=None, artifacts=ArtifactRegistry(root=tmp_path / "artifacts"),
                    worker=TurnWorker())


def _session_with_evidence():
    sid, _ = REGISTRY.create(f"http://verification-{uuid.uuid4().hex}.test",
                             owner="owner-a", org_id="org-a")
    session = REGISTRY.get(sid)
    session.data["findings"] = _findings()
    session.data["evidence"] = evidence.evidence_for_session(session)
    return session


def _ctx(session):
    return Context(session=session, session_id=session.sid, author="operator-a",
                   asset=session.target)


def _fix_twice(session, services):
    handle_fix({}, _ctx(session), services)
    handle_fix({}, _ctx(session), services)
    assert all(it["status"] == "fixed"
               for it in session.data["remediation"]["items"])


def test_completed_verification_marks_evidence_verified(remediate_on, services,
                                                       tmp_path, monkeypatch):
    monkeypatch.setitem(settings.PATHS, "nuclei", str(tmp_path / "nuclei.exe"))
    (tmp_path / "nuclei.exe").touch()
    monkeypatch.setattr(scanner_mod, "run_nuclei", lambda target, timeout=300: [])

    session = _session_with_evidence()
    _fix_twice(session, services)
    handle_verify({}, _ctx(session), services)

    records = session.data["evidence"]["evidence"]
    assert records and all(r["verification_state"] == "verified" for r in records)
    for rec in records:
        assert rec["verification"]["actor"] == "operator-a"
        assert rec["verification"]["certificate_ref"].endswith(
            "verification_certificate:v1")
        assert [e["event"] for e in rec["custody"]][-1] == "verification"
        assert evidence.verify_record(rec) is True


def test_unavailable_verification_marks_evidence_unavailable(remediate_on, services,
                                                             monkeypatch):
    monkeypatch.setattr("aegis.intel.engines._tool", lambda name: None)

    session = _session_with_evidence()
    _fix_twice(session, services)
    handle_verify({}, _ctx(session), services)

    records = session.data["evidence"]["evidence"]
    assert records and all(r["verification_state"] == "unavailable" for r in records)
    assert all(r["verification_state"] != "verified" for r in records)
    assert all(evidence.verify_record(r) for r in records)
