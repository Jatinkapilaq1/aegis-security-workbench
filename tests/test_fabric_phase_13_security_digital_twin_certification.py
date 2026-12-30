"""P13-05 certification-gate tests for the Phase-13 SECURITY DIGITAL TWIN layer.

Verifies the doc-07 VAL -> CERT promotion discipline for CAP-EXV-TWIN / OP-EXV-TWIN:
the subject DECLARATION certifies nothing, canonical validation covers the ACTUAL
P13-01..05 canonical matrix (the interim "presentation surfaces" framing is NOT a row),
a CERT exists ONLY after canonical validation + APPROVED INDEPENDENT review + operator
sign-off, missing review/sign-off blocks issuance, and the binding is CONTENT-based —
a changed twin implementation source OR a changed evidence bundle invalidates it
(FX-028) while a documentation-only change does not. Fixture certifications are
DEMONSTRATION-ONLY and stay in a TEMPORARY ledger, never the production pair.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest

from aegis.fabric import phase_13_certification as p13cert
from aegis.fabric import security_twin as twin
from aegis.fabric.certification import (
    CERTIFICATION_CERTIFIED,
    CERTIFICATION_INVALIDATED,
    CERTIFICATION_UNBOUND,
    CertificationLedger,
)


def certification_evidence(claim, *, verified=True):
    return p13cert.P13DemonstratedEvidence(
        verified=verified,
        artifact="tests/test_fabric_phase_13_security_digital_twin.py",
        claim=claim,
    )


def valid_assessment(**overrides):
    demonstrated = {
        row.evidence_key: certification_evidence(f"{row.slice_id}: {row.requirement}")
        for row in p13cert.canonical_matrix()
    }
    base = dict(
        implementation_revision="c0ffee42",
        implementer="fabric-engine",
        phase13_passed=62,
        phase13_skipped=0,
        phase13_failed=0,
        full_suite_passed=3009,
        full_suite_skipped=18,
        full_suite_failed=0,
        demo_exit=0,
        demonstrated=demonstrated,
        twin_closure={
            "truth_cells_never_raw": True,
            "read_time_freshness_derivation_on_read": True,
        },
    )
    base.update(overrides)
    return p13cert.P13Assessment(**base)


def fresh_gate(tmp_path):
    ledger = CertificationLedger(
        _store_path=tmp_path / "certifications.json")
    registry = p13cert.Phase13CertificationRegistry(
        _store_path=tmp_path / "phase_13_certifications.json")
    return registry, ledger


def approved_review(reviewer_id="independent-reviewer"):
    return p13cert.P13IndependentReview(
        reviewer_id=reviewer_id,
        role="independent-assurance-revator",
        verdict=p13cert.REVIEW_APPROVED,
        derived_from_artifacts=True,
    )


def test_certification_declaration_is_separate_from_issued_cert(tmp_path):
    # The dict declaration certifies NOTHING: no status, no cert_id, no ledger record.
    decl = twin.twin_certification_subject()
    assert isinstance(decl, dict)
    assert "conditions" in decl and "exclusions" in decl
    assert "status" not in decl and "cert_id" not in decl
    assert decl["capability_id"] == "CAP-EXV-TWIN"
    assert decl["authority_envelope"] == "derived-security-digital-twin-projection"
    # The INT-bound record is UNBOUND, never CERT, and the ledger stays EMPTY until the
    # gate actually issues.
    int_record = twin.twin_certification_int_record("CERT-TWIN-1000")
    assert int_record.status == CERTIFICATION_UNBOUND
    registry, ledger = fresh_gate(tmp_path)
    assert registry.contains("CERT-TWIN-1000") is False
    with pytest.raises(Exception):
        ledger.get("CERT-TWIN-1000")


def test_certification_binding_binds_twin_implementation_and_evidence(tmp_path):
    plain = twin.twin_certification_binding()
    bound_a = twin.twin_certification_binding("evidence-digest-a")
    bound_b = twin.twin_certification_binding("evidence-digest-b")
    assert plain.digest() != bound_a.digest()
    assert bound_a.digest() != bound_b.digest()
    subject = bound_a.as_dict()
    assert subject["capability_id"] == "CAP-EXV-TWIN"
    assert subject["provider_id"] == "PROV-EXV-TWIN"
    assert subject["adapter_id"] == "ADP-EXV-TWIN"
    assert subject["capability_contract_schema_version"] == "1.0.0"
    assert subject["normalizer_schema_version"] == "1.0.0"
    # The binding is CONTENT-based: adapter_implementation_digest =
    # sha256(twin module SOURCE digest + "/" + evidence-bundle digest).
    evidence = "evidence-bundle-01"
    source_digest = twin._twin_implementation_source_digest() or ""
    combined = hashlib.sha256(
        source_digest.encode("utf-8") + b"/" + evidence.encode("utf-8")
    ).hexdigest()
    assert twin.twin_certification_binding(evidence).adapter_implementation_digest == \
        combined


def test_canonical_validation_covers_every_canonical_matrix_row():
    ok = p13cert.validate_phase_13_assessment(valid_assessment())
    assert ok.valid
    assert ok.covered_rows == tuple(
        row.slice_id for row in p13cert.canonical_matrix())
    # The canonical matrix is P13-01..03 (the DT-012 four-member query surface) + P13-05
    # (the gate itself); the interim off-canonical "presentation surfaces" framing is
    # deliberately NOT a certified row.
    assert {row.slice_id for row in p13cert.canonical_matrix()} == {
        "P13-01", "P13-02", "P13-03", "P13-05"}


def test_canonical_validation_fails_closed_on_each_obligation():
    missing = valid_assessment(
        demonstrated=dict(valid_assessment().demonstrated))
    del missing.demonstrated["admin_export_audit"]
    bad = p13cert.validate_phase_13_assessment(missing)
    assert not bad.valid
    assert any("P13-03" in f and "admin_export_audit" in f for f in bad.failures)

    for kwargs, fragment in (
        ({"implementation_revision": ""}, "implementation revision"),
        ({"demo_exit": 1}, "demo exit"),
        ({"phase13_failed": 1}, "phase-13 files report failures"),
        ({"full_suite_failed": 2}, "full suite reports failures"),
        ({"phase13_passed": 3}, "layer floor"),
        ({"full_suite_passed": 1}, "baseline"),
        ({"twin_closure": {
            "truth_cells_never_raw": False,
            "read_time_freshness_derivation_on_read": True}},
         "truth cells must persist ONLY as derived"),
        ({"twin_closure": {
            "truth_cells_never_raw": True,
            "read_time_freshness_derivation_on_read": False}},
         "derivation-on-read"),
    ):
        result = p13cert.validate_phase_13_assessment(valid_assessment(**kwargs))
        assert not result.valid, fragment
        assert any(fragment in f for f in result.failures), fragment


def test_assessment_digest_is_deterministic_and_evidence_sensitive():
    base = valid_assessment()
    assert p13cert.assessment_digest(base) == \
        p13cert.assessment_digest(valid_assessment())
    assert p13cert.assessment_digest(base) != p13cert.assessment_digest(
        valid_assessment(implementer="someone-else"))
    assert p13cert.assessment_digest(base) != p13cert.assessment_digest(
        valid_assessment(implementation_revision="deadbeef99"))


def test_issue_requires_canonical_validation_and_review_and_operator(tmp_path):
    registry, ledger = fresh_gate(tmp_path)
    review = approved_review()
    with pytest.raises(p13cert.CertificationGateError) as exc:
        p13cert.issue_phase_13_certification(
            registry, ledger, cert_id="CERT-TWIN-2000",
            assessment=valid_assessment(implementation_revision=""),
            review=review, operator="op-1")
    assert "canonical validation failed" in str(exc.value)
    assert registry.contains("CERT-TWIN-2000") is False
    with pytest.raises(Exception):
        ledger.get("CERT-TWIN-2000")

    rejected = p13cert.P13IndependentReview(
        reviewer_id="independent-reviewer", role="assurance",
        verdict=p13cert.REVIEW_REJECTED, derived_from_artifacts=True)
    with pytest.raises(p13cert.CertificationGateError) as exc:
        p13cert.issue_phase_13_certification(
            registry, ledger, cert_id="CERT-TWIN-2000",
            assessment=valid_assessment(), review=rejected, operator="op-1")
    assert "not approved" in str(exc.value)

    not_from_artifacts = p13cert.P13IndependentReview(
        reviewer_id="independent-reviewer", role="assurance",
        verdict=p13cert.REVIEW_APPROVED, derived_from_artifacts=False)
    with pytest.raises(p13cert.CertificationGateError) as exc:
        p13cert.issue_phase_13_certification(
            registry, ledger, cert_id="CERT-TWIN-2000",
            assessment=valid_assessment(), review=not_from_artifacts, operator="op-1")
    assert "artifacts alone" in str(exc.value)

    with pytest.raises(p13cert.CertificationGateError) as exc:
        p13cert.issue_phase_13_certification(
            registry, ledger, cert_id="CERT-TWIN-2000",
            assessment=valid_assessment(), review=review, operator="   ")
    assert "operator" in str(exc.value)


def test_issue_requires_reviewer_independent_of_implementer(tmp_path):
    registry, ledger = fresh_gate(tmp_path)
    same_person = p13cert.P13IndependentReview(
        reviewer_id="fabric-engine", role="independent-assurance",
        verdict=p13cert.REVIEW_APPROVED, derived_from_artifacts=True)
    with pytest.raises(p13cert.CertificationGateError) as exc:
        p13cert.issue_phase_13_certification(
            registry, ledger, cert_id="CERT-TWIN-3000",
            assessment=valid_assessment(), review=same_person, operator="op-1")
    assert "independent of the implementer" in str(exc.value)
    assert registry.contains("CERT-TWIN-3000") is False


def test_missing_review_or_signoff_blocks_issuance(tmp_path):
    # A missing SIGN-OFF blocks issuance even with an approved, artifact-derived review.
    registry, ledger = fresh_gate(tmp_path)
    try:
        p13cert.issue_phase_13_certification(
            registry, ledger, cert_id="CERT-TWIN-3100",
            assessment=valid_assessment(), review=approved_review(), operator="")
    except p13cert.CertificationGateError as exc:
        assert "operator" in str(exc)
    else:
        pytest.fail("blank operator sign-off must block issuance")
    assert registry.contains("CERT-TWIN-3100") is False
    with pytest.raises(Exception):
        ledger.get("CERT-TWIN-3100")

    # A missing/REJECTED review blocks issuance even with an operator sign-off present.
    try:
        p13cert.issue_phase_13_certification(
            registry, ledger, cert_id="CERT-TWIN-3101",
            assessment=valid_assessment(), review=approved_review(),
            operator="operator-1")
    except p13cert.CertificationGateError as exc:
        pytest.fail(f"approved review must not be blocked: {exc}")
    assert registry.contains("CERT-TWIN-3101") is True

    try:
        p13cert.issue_phase_13_certification(
            registry, ledger, cert_id="CERT-TWIN-3102",
            assessment=valid_assessment(),
            review=p13cert.P13IndependentReview(
                reviewer_id="independent-reviewer", role="assurance",
                verdict=p13cert.REVIEW_REJECTED, derived_from_artifacts=True),
            operator="operator-1")
    except p13cert.CertificationGateError as exc:
        assert "not approved" in str(exc)
    else:
        pytest.fail("missing (not approved) review must block issuance")
    assert registry.contains("CERT-TWIN-3102") is False


def test_issue_binds_revision_and_evidence_and_survives_restart(tmp_path):
    registry, ledger = fresh_gate(tmp_path)
    assessment = valid_assessment(
        implementation_revision="c0ffee42", implementer="fabric-engine")
    record = p13cert.issue_phase_13_certification(
        registry, ledger, cert_id="CERT-TWIN-4000",
        assessment=assessment, review=approved_review(), operator="operator-1")
    assert record.status == CERTIFICATION_CERTIFIED
    # the appends survived: a FRESH process reopening the same paths recovers.
    restarted_ledger = CertificationLedger(
        _store_path=tmp_path / "certifications.json")
    restarted_registry = p13cert.Phase13CertificationRegistry(
        _store_path=tmp_path / "phase_13_certifications.json")
    recovered = restarted_ledger.get("CERT-TWIN-4000")
    assert recovered.status == CERTIFICATION_CERTIFIED
    entry = restarted_registry.get("CERT-TWIN-4000")
    assert entry.implementation_revision == "c0ffee42"
    assert entry.reviewer_id == "independent-reviewer"
    assert entry.operator == "operator-1"
    assert entry.scoped_operations == ("OP-EXV-TWIN",)
    # same evidence digest -> still CERTIFIED; changed evidence binds ->
    # INVALIDATED (FX-028), the historical record stays readable.
    assert p13cert.revalidate_phase_13_certification(
        recovered, evidence_bundle_digest=entry.evidence_bundle_digest) == \
        CERTIFICATION_CERTIFIED
    assert p13cert.revalidate_phase_13_certification(
        recovered, evidence_bundle_digest="changed-evidence") == \
        CERTIFICATION_INVALIDATED
    with pytest.raises(p13cert.CertificationGateError) as exc:
        p13cert.issue_phase_13_certification(
            restarted_registry, restarted_ledger, cert_id="CERT-TWIN-4000",
            assessment=assessment, review=approved_review(), operator="operator-1")
    assert "already issued" in str(exc.value)


def test_changed_implementation_or_evidence_invalidates_the_binding(tmp_path,
                                                                    monkeypatch):
    # The binding is CONTENT-based: a changed twin implementation source OR a changed
    # conformance-evidence bundle invalidates the issued claim; a documentation-only
    # (tracker) commit changes neither input and never invalidates.
    registry, ledger = fresh_gate(tmp_path)
    record = p13cert.issue_phase_13_certification(
        registry, ledger, cert_id="CERT-TWIN-DOCS",
        assessment=valid_assessment(implementation_revision="c0ffee42"),
        review=approved_review(), operator="operator-1")
    entry = registry.get("CERT-TWIN-DOCS")
    # recomputing with the SAME source + evidence reproduces the SAME binding (an
    # intervening documentation-only change alters neither input).
    assert p13cert.revalidate_phase_13_certification(
        record, evidence_bundle_digest=entry.evidence_bundle_digest) == \
        CERTIFICATION_CERTIFIED
    assert p13cert.revalidate_phase_13_certification(
        record, evidence_bundle_digest="different-evidence") == \
        CERTIFICATION_INVALIDATED
    # a change to the twin implementation SOURCE changes the binding input and
    # invalidates even under the very evidence the cert was issued with.
    assert twin._twin_implementation_source_digest()  # live module source is present
    monkeypatch.setattr(twin, "_twin_implementation_source_digest",
                        lambda: "tampered-twin-source")
    changed_binding = twin.twin_certification_binding(entry.evidence_bundle_digest)
    assert changed_binding.adapter_implementation_digest != \
        record.subject.adapter_implementation_digest
    assert p13cert.revalidate_phase_13_certification(
        record, evidence_bundle_digest=entry.evidence_bundle_digest) == \
        CERTIFICATION_INVALIDATED


def test_fixture_cert_is_demonstration_only_in_a_temporary_ledger(tmp_path):
    # A DEMONSTRATION-ONLY cert (fixture reviewer/operator, synthetic assessment) is
    # issued into a TEMPORARY ledger; it must NEVER reach the production pair.
    demo_registry = p13cert.Phase13CertificationRegistry(
        _store_path=tmp_path / "demo" / "phase_13_certifications.json")
    demo_ledger = CertificationLedger(
        _store_path=tmp_path / "demo" / "certifications.json")
    record = p13cert.issue_phase_13_certification(
        demo_registry, demo_ledger, cert_id="CERT-TWIN-DEMO-1",
        assessment=valid_assessment(),
        review=p13cert.P13IndependentReview(
            reviewer_id="reviewer:fabric-phase13-demo", role="independent-assurance",
            verdict=p13cert.REVIEW_APPROVED, derived_from_artifacts=True),
        operator="op:synthetic-phase13-demo")
    assert record.status == CERTIFICATION_CERTIFIED
    # the production pair (a SEPARATE, real-data-path-like dossier) has nothing.
    prod_registry = p13cert.Phase13CertificationRegistry(
        _store_path=tmp_path / "prod" / "phase_13_certifications.json")
    prod_ledger = CertificationLedger(
        _store_path=tmp_path / "prod" / "certifications.json")
    assert prod_registry.contains("CERT-TWIN-DEMO-1") is False
    with pytest.raises(Exception):
        prod_ledger.get("CERT-TWIN-DEMO-1")


def test_current_revision_reads_the_actual_implementation_revision():
    rev = p13cert.current_revision()
    if rev == "":
        # non-git environment: the gate refuses to issue an unrevisioned CERT.
        return
    assert len(rev) == 12 and all(c in "0123456789abcdef" for c in rev)
    # Re-read the canonical tuple directly (never a narrowed mirror) so the checked set
    # is the SAME ground truth the certification binds to.
    root = Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        ["git", "log", "-1", "--format=%H", "--",
         *p13cert._PHASE_13_REVISION_TRACKED_PATHS],
        cwd=str(root), capture_output=True, text=True, timeout=5)
    if proc.returncode == 0:
        sha = proc.stdout.strip()
        if len(sha) == 40 and all(c in "0123456789abcdef" for c in sha):
            assert rev == sha[:12]