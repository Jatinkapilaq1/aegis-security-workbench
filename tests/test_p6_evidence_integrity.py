"""P6 Evidence & Policy Core: integrity, attribution, verification and custody.

Synthetic findings/records only. No product store or tenancy database is touched.
"""
from types import SimpleNamespace

import pytest

from aegis.intel import evidence


def _finding(*, name="SQL Injection", evidence_text="raw response body", source="Nuclei",
             matched_at="https://t.test/u?id=1"):
    return {"name": name, "severity": "high", "evidence": evidence_text,
            "source": source, "matched_at": matched_at}


def _session(findings, owner="owner-a", org_id="org-a"):
    return SimpleNamespace(sid="s1", owner=owner, org_id=org_id,
                           data={"findings": findings, "_evidence_seq": 0})


def test_record_carries_integrity_attribution_and_valid_custody():
    records, seq, capped = evidence.capture_evidence(
        [_finding()], "s1", owner="owner-a", org_id="org-a")

    assert seq == 1 and capped is False
    rec = records[0]
    assert rec["session_id"] == "s1"
    assert rec["actor"] == "owner-a"
    assert rec["org_id"] == "org-a"
    assert rec["case_ref"] == "case:s1:finding:0"
    assert rec["provenance"]["source"] == "Nuclei"
    assert rec["provenance"]["session_id"] == "s1"
    assert rec["verification_state"] == "unverified"
    assert rec["integrity"]["algorithm"] == "sha256"
    assert rec["integrity"]["digest"] == evidence._digest("raw response body")
    assert evidence.verify_record(rec) is True
    assert evidence.custody_chain_valid(rec) is True
    assert [e["event"] for e in rec["custody"]] == ["captured"]


def test_tampered_payload_or_custody_is_detected():
    records, _, _ = evidence.capture_evidence([_finding()], "s1")
    rec = records[0]

    tampered = {**rec, "raw": "attacker replaced the evidence"}
    assert evidence.verify_record(tampered) is False
    assert evidence.custody_chain_valid(tampered) is False

    broken = {**rec, "custody": [dict(rec["custody"][0])]}
    broken["custody"][0]["hash"] = "f" * 64
    assert evidence.custody_chain_valid(broken) is False
    assert evidence.verify_record(broken) is False


def test_mark_verification_is_chained_and_fails_closed():
    records, _, _ = evidence.capture_evidence([_finding()], "s1")
    cert = {
        "status": "PASS - all identified issues resolved",
        "engine": "completed", "verified": True, "completed": True,
        "results": [{"template_id": "sqli-1", "resolved": True}],
    }
    updated, rec = evidence.mark_verification(
        records, "finding:s1:0", "verified", actor="owner-a",
        certificate_ref="artifact:s1:verification_certificate:v1",
        certificate=cert, sid="s1")

    assert rec is not None
    assert rec["verification_state"] == "verified"
    assert rec["verification"]["certificate_ref"].endswith("verification_certificate:v1")
    assert rec["verification"]["certificate_fingerprint"]
    assert rec["verification"]["evidence_fingerprint"]
    assert [e["event"] for e in rec["custody"]] == ["captured", "verification"]
    assert evidence.verify_record(rec) is True
    assert evidence.verification_claim_ok(rec, sid="s1", certificate=cert) is True

    # Unknown finding ref: no record is invented.
    untouched, missing = evidence.mark_verification(
        records, "finding:s1:999", "verified", certificate=cert, sid="s1",
        certificate_ref="artifact:s1:verification_certificate:v1")
    assert missing is None and untouched == records
    # Unknown state is rejected rather than persisted.
    with pytest.raises(ValueError):
        evidence.mark_verification(records, "finding:s1:0", "probably-fixed",
                                   certificate=cert, sid="s1")


def test_changed_payload_resets_verification_and_keeps_stable_id():
    records, seq, _ = evidence.capture_evidence([_finding()], "s1", owner="owner-a")
    cert = {
        "status": "PASS - all identified issues resolved",
        "engine": "completed", "verified": True, "completed": True,
        "results": [{"template_id": "sqli-1", "resolved": True}],
    }
    verified, _ = evidence.mark_verification(
        records, "finding:s1:0", "verified", actor="owner-a",
        certificate_ref="artifact:s1:verification_certificate:v1",
        certificate=cert, sid="s1")
    assert verified[0]["verification_state"] == "verified"

    changed = _finding(evidence_text="different response")
    updated, seq2, _ = evidence.capture_evidence([changed], "s1", existing=verified, seq=seq)

    assert seq2 == seq                       # no new record consumed
    assert updated[0]["id"] == records[0]["id"]
    assert updated[0]["verification_state"] == "unverified"
    assert [e["event"] for e in updated[0]["custody"]] == [
        "captured", "verification", "updated"]
    assert evidence.verify_record(updated[0]) is True


def test_evidence_for_session_uses_server_resolved_owner_and_org():
    session = _session([_finding()], owner="owner-b", org_id="org-b")
    index = evidence.evidence_for_session(session)
    rec = index["evidence"][0]
    assert rec["actor"] == "owner-b"
    assert rec["org_id"] == "org-b"
    assert session.data["_evidence_seq"] == 1
