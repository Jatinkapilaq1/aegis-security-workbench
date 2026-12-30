"""Verification claims must be bound to recorded, session-local retest evidence.

Hermetic unit boundary only: synthetic sessions and an in-memory artifact registry.
No application startup, lifespan, tenancy import, external binary or network access.
"""
from types import SimpleNamespace

import pytest

from aegis.intel import casefile as cf

SID = "verify-s1"
TARGET = "http://127.0.0.1:8765/"
FREF = f"finding:{SID}:0"
CERT_ID = f"{SID}:verification_certificate:v1"
CERT_REF = f"artifact:{CERT_ID}"
TEMPLATE_ID = "tid-1"


from aegis import artifacts as artifacts_mod


class _Artifacts:
    """Only the artifact operations the certificate loader is allowed to use."""

    def __init__(self, records=None, payloads=None):
        self.records = records or {}
        self.payloads = payloads or {}

    def resolve_ref(self, sid, ref):
        if not ref.startswith("artifact:"):
            return None
        rec = self.records.get(ref.split(":", 1)[1])
        if rec is None or rec.get("sid") != sid or rec.get("status") != "ready":
            return None
        return dict(rec)

    def get(self, aid):
        rec = self.records.get(aid)
        return dict(rec) if rec else None

    def load_payload(self, aid):
        payload = self.payloads.get(aid)
        return dict(payload) if isinstance(payload, dict) else None


def _certificate(*, engine="completed", target=TARGET, resolved=True, template_id=TEMPLATE_ID,
                 include_result=True):
    cert = {"engine": engine, "target": target, "status": "PASS - all identified issues "
            "resolved", "timestamp": "2026-01-01 00:00:00"}
    if include_result:
        cert["results"] = [{"template_id": template_id, "name": "Finding 1",
                            "resolved": resolved}]
    return cert


def _record(*, sid=SID, status="ready", atype="verification_certificate", payload=None):
    rec = {"id": CERT_ID, "sid": sid, "type": atype, "status": status, "version": 1}
    if isinstance(payload, dict):
        rec["content_hash"] = artifacts_mod.content_hash(payload)
    return rec


def _install(monkeypatch, *, record=None, cert=None):
    if record is None:
        record = _record(payload=cert)
    artifacts = _Artifacts({CERT_ID: record}, {CERT_ID: cert} if cert is not None else {})
    monkeypatch.setattr(cf, "artifact_registry", artifacts)
    return artifacts


def _session(*, status="verified", verify_ref=CERT_REF, target=TARGET):
    return SimpleNamespace(sid=SID, target=target, data={
        "findings": [{"template_id": TEMPLATE_ID, "name": "Finding 1",
                      "severity": "high", "matched_at": "/login", "source": "Nuclei",
                      "evidence": "verbatim response", "info": "detected"}],
        "remediation": {"version": 1, "items": [{
            "finding_ref": FREF, "template_id": TEMPLATE_ID, "status": status,
            "verify_ref": verify_ref,
        }]},
    })


def _scope(session, results=None):
    scope = cf._records_in_scope(session, 0)
    assert scope is not None
    if results is not None:
        scope["results"] = results
    return scope


def _verification(session, results=None):
    return cf._verification_state(session, _scope(session, results))


def test_status_only_verified_cannot_claim_verified_fixed(monkeypatch):
    _install(monkeypatch)  # no certificate payload at all
    session = _session(verify_ref=None)

    state = _verification(session)
    assert state["state"] == "NOT_RETESTED"

    case = cf.build_case(session, FREF)
    assert case["verification"]["state"] == "NOT_RETESTED"
    assert case["exploitability"]["state"] != "VERIFIED"
    assert case["claim_strength"]["remediation"]["strength"] != "VERIFIED"
    assert case["completeness"]["verification"]["availability"] != "available"
    assert case["engineering_handoff"]["retest_required"] is True


def test_missing_unreadable_certificate_is_inconclusive(monkeypatch):
    _install(monkeypatch)
    assert _verification(_session())["state"] == "RETEST_INCONCLUSIVE"


def test_completed_same_session_resolved_certificate_verifies_finding(monkeypatch):
    _install(monkeypatch, cert=_certificate())
    session = _session()

    state = _verification(session)
    assert state == {"state": "VERIFIED_FIXED", "refs": [CERT_REF]}

    case = cf.build_case(session, FREF)
    assert case["verification"] == state
    assert case["exploitability"]["state"] == "VERIFIED"
    assert case["claim_strength"]["remediation"]["strength"] == "VERIFIED"
    assert case["claim_strength"]["remediation"]["basis"] == sorted([FREF, CERT_REF])
    assert case["completeness"]["verification"]["availability"] == "available"
    assert case["engineering_handoff"]["retest_required"] is False


def test_foreign_session_certificate_is_rejected(monkeypatch):
    _install(monkeypatch, record=_record(sid="other-session"), cert=_certificate())
    assert _verification(_session())["state"] == "RETEST_INCONCLUSIVE"


def test_non_ready_certificate_is_rejected(monkeypatch):
    _install(monkeypatch, record=_record(status="generating"), cert=_certificate())
    assert _verification(_session())["state"] == "RETEST_INCONCLUSIVE"


def test_wrong_artifact_type_is_rejected(monkeypatch):
    _install(monkeypatch, record=_record(atype="executive_summary"), cert=_certificate())
    assert _verification(_session())["state"] == "RETEST_INCONCLUSIVE"


def test_unavailable_engine_reports_unavailable(monkeypatch):
    _install(monkeypatch, cert=_certificate(engine="unavailable"))
    assert _verification(_session())["state"] == "RETEST_UNAVAILABLE"


@pytest.mark.parametrize("cert", [
    _certificate(engine="partial"),
    _certificate(target="http://127.0.0.1:9999/"),
    _certificate(include_result=False),
    _certificate(template_id="different-template"),
])
def test_incomplete_or_nonmatching_certificate_is_inconclusive(monkeypatch, cert):
    _install(monkeypatch, cert=cert)
    assert _verification(_session())["state"] == "RETEST_INCONCLUSIVE"


def test_unresolved_result_reports_still_present(monkeypatch):
    _install(monkeypatch, cert=_certificate(resolved=False))
    assert _verification(_session())["state"] == "STILL_PRESENT"


def test_resolved_certificate_without_work_transition_is_not_promoted(monkeypatch):
    _install(monkeypatch, cert=_certificate())
    session = _session(status="fixed")
    case = cf.build_case(session, FREF)
    assert case["verification"]["state"] == "RETEST_INCONCLUSIVE"
    assert case["exploitability"]["state"] != "VERIFIED"
    assert case["claim_strength"]["remediation"]["strength"] != "VERIFIED"


def test_negative_retest_result_contradicts_resolved_certificate(monkeypatch):
    _install(monkeypatch, cert=_certificate())
    results = {"investigation:negative": {"outcome": "tested_not_observed"}}
    assert _verification(_session(), results)["state"] == "RETEST_INCONCLUSIVE"


def test_fixed_item_with_negative_retest_and_no_certificate_is_not_reproduced(monkeypatch):
    _install(monkeypatch)
    results = {"investigation:negative": {"outcome": "tested_not_observed"}}
    assert _verification(_session(status="fixed", verify_ref=None), results)["state"] == \
        "NOT_REPRODUCED"
