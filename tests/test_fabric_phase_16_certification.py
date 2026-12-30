"""P16-03 - T3 certification gate: binding invalidation and issuance refusals.

Covers behaviour specific to CAP-EXV-XDOM that the generic certification tests
(test_fabric_certification.py) do not:

- the implementation digest binds cross_domain_mapping.py, not the binder;
- changing T3 source bytes invalidates the binding, and so does changing the
  acceptance evidence, while a documentation-only change preserves it;
- issuance is refused - writing nothing - when review is missing, rejected, or
  sign-off is missing;
- approved fixture identities can issue only into a temporary ledger, and that
  ledger is asserted unchanged after every refusal.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from aegis.fabric import phase_16_certification as p16
from aegis.fabric.certification import (
    CERTIFICATION_CERTIFIED,
    CERTIFICATION_INVALIDATED,
    CERTIFICATION_UNBOUND,
    CertificationLedger,
)
from aegis.fabric.correlation import correlation_certification_subject

T3_PATH = Path(p16.__file__).parent / "cross_domain_mapping.py"
EVIDENCE_PATH = Path(p16.__file__).resolve().parents[2] / "tests" / (
    "test_fabric_phase_16_cross_domain_mapping.py"
)
DOC_PATH = Path(p16.__file__).resolve().parents[2] / "docs" / (
    "fabric_phase_16_cross_domain_correlation_status.md"
)

CERT_ID = "CERT-EXV-XDOM-P16-03"


def _assessment(**overrides):
    base = dict(
        implementation_revision="deadbeefcafe",
        implementer="t3-implementer",
        p16_passed=120,
        p16_failed=0,
        p16_skipped=0,
        full_suite_passed=3406,
        full_suite_failed=0,
        full_suite_skipped=18,
        demonstrated={"xdom.t3.mapping": True},
        demonstration_only=True,
    )
    base.update(overrides)
    return p16.T3Assessment(**base)


def _approved_review(**overrides):
    base = dict(
        reviewer_id="independent-reviewer",
        role="FABRIC-CERT-REVIEWER",
        verdict=p16.REVIEW_APPROVED,
        derived_from_artifacts=True,
    )
    base.update(overrides)
    return p16.T3IndependentReview(**base)


def _ledger(tmp_path):
    """A temporary, durable ledger - never the production ledger."""
    return CertificationLedger(_store_path=tmp_path / "ledger.json")


def _assert_ledger_untouched(ledger, registry, cert_id=CERT_ID, tmp_path=None):
    assert registry.contains(cert_id) is False
    assert registry.entries() == ()
    with pytest.raises(Exception):
        ledger.get(cert_id)
    if tmp_path is not None:
        assert not (tmp_path / "ledger.json").exists()


# ---------------------------------------------------------------------------
# The binding
# ---------------------------------------------------------------------------


def test_implementation_digest_binds_t3_module_bytes():
    """The digest is the T3 source, not the module that computes the digest."""
    expected = hashlib.sha256(T3_PATH.read_bytes()).hexdigest()
    subject = p16.cross_domain_mapping_certification_subject()
    assert subject.adapter_implementation_digest == expected
    assert subject.adapter_implementation_digest != hashlib.sha256(
        Path(p16.__file__).read_bytes()
    ).hexdigest()


def test_changing_t3_source_bytes_invalidates_binding(tmp_path, monkeypatch):
    record = p16.cross_domain_mapping_certification_record(CERT_ID)
    before = p16.cross_domain_mapping_certification_subject()
    assert p16.revalidate_t3_certification(record, before) is not CERTIFICATION_INVALIDATED

    mutated = tmp_path / "cross_domain_mapping.py"
    mutated.write_bytes(T3_PATH.read_bytes() + b"\n# T3 source mutation\n")
    monkeypatch.setattr(
        p16, "_t3_source_bytes", lambda: mutated.read_bytes(), raising=True
    )
    monkeypatch.setattr(
        p16, "T3_IMPLEMENTATION_MODULE", mutated.name, raising=True
    )

    after = p16.cross_domain_mapping_certification_subject()
    assert after.adapter_implementation_digest != before.adapter_implementation_digest
    assert (
        p16.revalidate_t3_certification(record, after) == CERTIFICATION_INVALIDATED
    )


def _stage_evidence_tree(tmp_path, monkeypatch, evidence_bytes, doc_bytes=None):
    """Point the evidence lookup at a staged tree under tmp_path.

    Returns (evidence_file, doc_file). ``doc_file`` only exists when doc_bytes
    is supplied, which lets a test mutate documentation that the binding must
    ignore.
    """
    root = tmp_path / "staged"
    (root / "tests").mkdir(parents=True)
    evidence = root / "tests" / p16.T3_EVIDENCE_FILE
    evidence.write_bytes(evidence_bytes)
    doc = None
    if doc_bytes is not None:
        (root / "docs").mkdir(parents=True)
        doc = root / "docs" / DOC_PATH.name
        doc.write_bytes(doc_bytes)
    monkeypatch.setattr(p16, "_repo_root", lambda: root)
    return evidence, doc


def test_changing_acceptance_evidence_invalidates_binding(tmp_path, monkeypatch):
    """Mutate the acceptance evidence itself, then revalidate an issued cert."""
    # Sanity: against the real tree the digest is the real file's digest.
    assert p16.t3_evidence_digest() == hashlib.sha256(
        EVIDENCE_PATH.read_bytes()
    ).hexdigest()

    evidence, _ = _stage_evidence_tree(
        tmp_path, monkeypatch, EVIDENCE_PATH.read_bytes()
    )
    before = p16.cross_domain_mapping_certification_subject()
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    record = p16.issue_t3_certification(
        ledger,
        registry,
        cert_id=CERT_ID,
        assessment=_assessment(),
        review=_approved_review(),
        operator="ops-lead",
    )
    assert record.status == CERTIFICATION_CERTIFIED
    assert p16.revalidate_t3_certification(record) is not CERTIFICATION_INVALIDATED

    # Controlled change to the acceptance evidence only.
    evidence.write_bytes(EVIDENCE_PATH.read_bytes() + b"\n# evidence mutation\n")
    assert p16.t3_evidence_digest() != hashlib.sha256(
        EVIDENCE_PATH.read_bytes()
    ).hexdigest()

    after = p16.cross_domain_mapping_certification_subject()
    assert after.truth_ceiling_digest != before.truth_ceiling_digest
    assert after != before
    assert p16.revalidate_t3_certification(record) == CERTIFICATION_INVALIDATED


def test_documentation_only_change_preserves_binding(tmp_path, monkeypatch):
    """Mutate documentation, then revalidate an issued cert: still CERTIFIED."""
    evidence, doc = _stage_evidence_tree(
        tmp_path,
        monkeypatch,
        EVIDENCE_PATH.read_bytes(),
        doc_bytes=b"# original tracker text\n",
    )
    before = p16.cross_domain_mapping_certification_subject()
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    record = p16.issue_t3_certification(
        ledger,
        registry,
        cert_id=CERT_ID,
        assessment=_assessment(),
        review=_approved_review(),
        operator="ops-lead",
    )
    assert record.status == CERTIFICATION_CERTIFIED

    # Controlled change to documentation only; evidence and T3 source untouched.
    doc.write_bytes(b"# rewritten tracker text with unrelated prose\n\nmore.\n")
    assert doc.read_bytes() != b"# original tracker text\n"

    after = p16.cross_domain_mapping_certification_subject()
    assert after == before
    assert p16.revalidate_t3_certification(record) is not CERTIFICATION_INVALIDATED
    assert ledger.get(CERT_ID).status == CERTIFICATION_CERTIFIED


def test_t3_does_not_inherit_correlation_certification():
    t3 = p16.cross_domain_mapping_certification_subject()
    t1 = correlation_certification_subject()
    assert t3.capability_id != t1.capability_id
    assert t3.adapter_implementation_digest != t1.adapter_implementation_digest
    assert t3.digest() != t1.digest()


# ---------------------------------------------------------------------------
# Issuance refusals - nothing may be written
# ---------------------------------------------------------------------------


def test_missing_review_refuses_and_writes_nothing(tmp_path):
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    with pytest.raises(p16.CertificationGateError):
        p16.issue_t3_certification(
            ledger,
            registry,
            cert_id=CERT_ID,
            assessment=_assessment(),
            review=None,
            operator="ops-lead",
        )
    _assert_ledger_untouched(ledger, registry, tmp_path=tmp_path)


def test_rejected_review_refuses_and_writes_nothing(tmp_path):
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    with pytest.raises(p16.CertificationGateError):
        p16.issue_t3_certification(
            ledger,
            registry,
            cert_id=CERT_ID,
            assessment=_assessment(),
            review=_approved_review(verdict=p16.REVIEW_REJECTED),
            operator="ops-lead",
        )
    _assert_ledger_untouched(ledger, registry, tmp_path=tmp_path)


def test_missing_operator_signoff_refuses_and_writes_nothing(tmp_path):
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    with pytest.raises(p16.CertificationGateError):
        p16.issue_t3_certification(
            ledger,
            registry,
            cert_id=CERT_ID,
            assessment=_assessment(),
            review=_approved_review(),
            operator="   ",
        )
    _assert_ledger_untouched(ledger, registry, tmp_path=tmp_path)


def test_self_review_refuses_and_writes_nothing(tmp_path):
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    with pytest.raises(p16.CertificationGateError):
        p16.issue_t3_certification(
            ledger,
            registry,
            cert_id=CERT_ID,
            assessment=_assessment(),
            review=_approved_review(reviewer_id="T3-Implementer"),
            operator="ops-lead",
        )
    _assert_ledger_untouched(ledger, registry, tmp_path=tmp_path)


def test_review_without_artifacts_refuses_and_writes_nothing(tmp_path):
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    with pytest.raises(p16.CertificationGateError):
        p16.issue_t3_certification(
            ledger,
            registry,
            cert_id=CERT_ID,
            assessment=_assessment(),
            review=_approved_review(derived_from_artifacts=False),
            operator="ops-lead",
        )
    _assert_ledger_untouched(ledger, registry, tmp_path=tmp_path)


def test_failed_assessment_refuses_and_writes_nothing(tmp_path):
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    with pytest.raises(p16.CertificationGateError):
        p16.issue_t3_certification(
            ledger,
            registry,
            cert_id=CERT_ID,
            assessment=_assessment(full_suite_failed=1),
            review=_approved_review(),
            operator="ops-lead",
        )
    _assert_ledger_untouched(ledger, registry, tmp_path=tmp_path)


# ---------------------------------------------------------------------------
# Approved demonstration-only issuance, temporary ledger
# ---------------------------------------------------------------------------


def test_approved_fixture_issues_into_temporary_ledger(tmp_path):
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    record = p16.issue_t3_certification(
        ledger,
        registry,
        cert_id=CERT_ID,
        assessment=_assessment(),
        review=_approved_review(),
        operator="ops-lead",
        now_epoch=1700000000,
    )
    assert record.status == CERTIFICATION_CERTIFIED
    assert ledger.get(CERT_ID).status == CERTIFICATION_CERTIFIED

    entry = registry.get(CERT_ID)
    assert entry.demonstration_only is True
    assert entry.verdict == p16.REVIEW_APPROVED
    assert entry.operator == "ops-lead"
    assert entry.t3_implementation_digest == p16.t3_implementation_digest()
    assert p16.revalidate_t3_certification(record) is not CERTIFICATION_INVALIDATED

    # Durable only in the temporary ledger, and no silent re-issue.
    assert (tmp_path / "ledger.json").is_file()
    with pytest.raises(p16.CertificationGateError):
        p16.issue_t3_certification(
            ledger,
            registry,
            cert_id=CERT_ID,
            assessment=_assessment(),
            review=_approved_review(),
            operator="ops-lead",
        )


def test_issued_certificate_invalidates_after_t3_change(tmp_path, monkeypatch):
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    record = p16.issue_t3_certification(
        ledger,
        registry,
        cert_id=CERT_ID,
        assessment=_assessment(),
        review=_approved_review(),
        operator="ops-lead",
    )
    mutated = tmp_path / "cross_domain_mapping.py"
    mutated.write_bytes(T3_PATH.read_bytes() + b"\n# post-issuance T3 mutation\n")
    monkeypatch.setattr(p16, "_t3_source_bytes", lambda: mutated.read_bytes())
    assert p16.revalidate_t3_certification(record) == CERTIFICATION_INVALIDATED


def test_ledger_survives_reload(tmp_path):
    ledger = _ledger(tmp_path)
    registry = p16.T3CertificationRegistry()
    p16.issue_t3_certification(
        ledger,
        registry,
        cert_id=CERT_ID,
        assessment=_assessment(),
        review=_approved_review(),
        operator="ops-lead",
    )
    reloaded = CertificationLedger(_store_path=tmp_path / "ledger.json")
    assert reloaded.get(CERT_ID).status == CERTIFICATION_CERTIFIED


def test_assessment_validation_is_explicit():
    assert p16.validate_t3_assessment(_assessment()).valid is True
    assert p16.validate_t3_assessment(_assessment(p16_failed=2)).valid is False
    assert (
        p16.validate_t3_assessment(_assessment(implementation_revision="")).valid is False
    )
    assert (
        p16.validate_t3_assessment(_assessment(demonstrated={"x": False})).valid
        is False
    )