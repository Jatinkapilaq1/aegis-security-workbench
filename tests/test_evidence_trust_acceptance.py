"""Focused acceptance tests for the evidence-trust release gap slice.

Synthetic sessions, local artifact registries and in-memory fakes only.
No tenancy module, protected store, external target or dependency install is used.
"""
import threading
import time
import uuid
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from config import settings
from aegis import artifacts as artifacts_mod
from aegis import execution
from aegis.intel import casefile as cf
from aegis.intel import evidence as ev
from aegis.web import server as server_mod
from aegis.web.driver import REGISTRY


class _Session:
    def __init__(self, sid):
        self.sid = sid
        self.data = {}


class _Artifacts:
    def __init__(self, rec, payload):
        self.rec = rec
        self.payload = payload

    def resolve_ref(self, sid, ref):
        if not ref.startswith("artifact:") or self.rec.get("sid") != sid:
            return None
        return dict(self.rec) if self.rec.get("status") == "ready" else None

    def get(self, aid):
        return dict(self.rec) if aid == self.rec.get("id") else None

    def load_payload(self, aid):
        return dict(self.payload) if aid == self.rec.get("id") else None


def _finding():
    return {
        "name": "SQL Injection",
        "template_id": "sqli-1",
        "severity": "high",
        "source": "Nuclei",
        "matched_at": "http://127.0.0.1:9/?id=1",
        "evidence": "raw engine observation",
    }


def _certificate(*, template="sqli-1", target="http://127.0.0.1:9/"):
    return {
        "status": "PASS - all identified issues resolved",
        "engine": "completed",
        "verified": True,
        "completed": True,
        "target": target,
        "before": 1,
        "after": 0,
        "results": [{"template_id": template, "name": "SQL Injection",
                     "resolved": True}],
    }


def test_certificate_claim_is_bound_to_exact_certificate_fingerprint():
    records, _, _ = ev.capture_evidence([_finding()], "s1")
    genuine = _certificate()
    records, rec = ev.mark_verification(
        records, "finding:s1:0", "verified", actor="owner-a",
        certificate_ref="artifact:s1:verification_certificate:v1",
        certificate=genuine, sid="s1")

    assert ev.verification_claim_ok(rec, sid="s1", certificate=genuine) is True

    foreign = _certificate(template="unrelated-template",
                           target="http://attacker.test/")
    assert ev.verification_claim_ok(rec, sid="s1", certificate=foreign) is False
    assert ev.effective_verification_state(rec, sid="s1",
                                           certificate=foreign) == "unverified"


def test_status_only_verified_claim_is_not_trusted():
    records, _, _ = ev.capture_evidence([_finding()], "s1")
    with pytest.raises(ValueError, match="certificate"):
        ev.mark_verification(
            records, "finding:s1:0", "verified", actor="owner-a",
            certificate_ref="artifact:s1:verification_certificate:v1")

    # A legacy stored record whose status field was hand-edited must still be
    # downgraded: no certificate fingerprint means no trusted verified claim.
    records, rec = ev.mark_verification(
        records, "finding:s1:0", "unavailable", actor="owner-a",
        certificate_ref="artifact:s1:verification_certificate:v1", sid="s1")
    legacy = dict(rec, verification_state="verified",
                  verification={**rec["verification"], "state": "verified"})
    assert ev.verification_claim_ok(legacy, sid="s1",
                                    certificate=_certificate()) is False
    assert ev.verification_claim_ok(legacy, sid="s1") is False


def test_casefile_marks_tampered_evidence_invalid_and_redacts_summary(monkeypatch):
    monkeypatch.setattr(settings, "FEATURE_INVESTIGATE", True)
    token = f"trust{uuid.uuid4().hex[:8]}"
    sid, _ = REGISTRY.create(f"http://{token}.test", owner="anonymous")
    session = REGISTRY.get(sid)
    session.emit_data("findings", [_finding()])
    fref = f"finding:{session.sid}:0"
    session.data["evidence"]["evidence"][0]["raw"] = "ATTACKER-CONTROLLED TEXT"

    case = cf.build_case(session, fref)
    assert case is not None
    capsule = case["observation"]["evidence_capsules"][0]
    assert capsule["evidence_integrity"] == "invalid"
    assert "ATTACKER-CONTROLLED TEXT" not in (capsule["summary"] or "")


def test_casefile_rejects_certificate_payload_not_matching_recorded_hash(monkeypatch):
    payload = _certificate()
    tampered = dict(payload, target="http://attacker.test/")
    rec = {
        "id": "s1:verification_certificate:v1",
        "sid": "s1",
        "type": "verification_certificate",
        "status": "ready",
        "content_hash": artifacts_mod.content_hash(payload),
    }
    monkeypatch.setattr(cf, "artifact_registry", _Artifacts(rec, tampered))
    session = SimpleNamespace(sid="s1", target="http://127.0.0.1:9/")

    assert cf._load_cert(session, "artifact:" + rec["id"]) is None


def test_corrupt_custody_and_integrity_shapes_do_not_crash_trust_checks():
    records, _, _ = ev.capture_evidence([_finding()], "s1")
    rec = dict(records[0], integrity="corrupt", custody={"0": "not-a-dict"})

    assert ev.verify_record(rec) is False
    checks = ev.provenance_checks(rec, sid="s1")
    assert checks["integrity_ok"] is False
    assert checks["custody_ok"] is False

    updated, marked = ev.mark_verification(
        [rec], "finding:s1:0", "unavailable", actor="owner-a", sid="s1")
    assert marked is None
    assert updated[0]["verification_state"] == "unverified"


def test_observation_sequence_is_unique_under_concurrency():
    session = _Session("concurrent-evidence")
    count = 32
    barrier = threading.Barrier(count)
    results = []

    def _record(index):
        barrier.wait()
        results.append(ev.record_observation(
            session, {"kind": "probe", "index": index},
            actor="agent", org_id=None, source="Local Agent"))

    threads = [threading.Thread(target=_record, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    records = [r for r in results if r is not None]
    assert len(records) == count
    assert len({r["id"] for r in records}) == count
    assert len({r["seq"] for r in records}) == count
    assert session.data["_evidence_seq"] == count


def test_manifest_distinguishes_unrecorded_from_ok_integrity(tmp_path):
    payload = {"text": "valid"}
    reg = artifacts_mod.ArtifactRegistry(root=tmp_path / "artifacts")
    hashed = reg.create(
        "s1", "risk_dashboard", payload=payload,
        content_hash=artifacts_mod.content_hash(payload))
    unhashed = reg.create("s1", "risk_dashboard", payload=payload)

    assert reg.manifest(hashed["id"])["payload_integrity"] == "ok"
    assert reg.manifest(unhashed["id"])["payload_integrity"] == "unrecorded"


def test_active_verification_claim_rejects_second_request():
    sid, _ = REGISTRY.create(
        f"http://verify-{uuid.uuid4().hex[:8]}.test", owner="anonymous")
    session = REGISTRY.get(sid)
    session.state = "done"
    session.execution.state = execution.DONE
    session.data["findings"] = [{
        "template_id": "hd-verify", "name": "Missing HSTS",
        "severity": "low", "source": "AEGIS Passive", "evidence": "fixture",
    }]
    session.data["verification_execution"] = {
        "execution_id": "in-flight", "state": "running",
    }

    with TestClient(server_mod.app) as client:
        response = client.post(f"/api/sessions/{sid}/verification")

    assert response.status_code == 409
    assert "already" in response.json()["detail"]
