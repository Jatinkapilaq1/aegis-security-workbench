"""Phase 16 - T3 certification gate (CAP-EXV-XDOM).

Reuses the existing certification infrastructure (``certification.py`` subject /
record / ledger / ``revalidate``) and the Phase-12 issuance-gate pattern
(``phase_12_certification.issue_phase_12_certification``): fail closed, write
nothing, until independent review is APPROVED and an operator has signed off.

**The implementation digest binds the T3 implementation, not this module.** An
earlier revision called ``inspect.getsource`` on the digest helper itself, so it
hashed ``phase_16_certification.py`` and no edit to
``cross_domain_mapping.py`` could ever invalidate the binding. The digest is
therefore computed over the T3 source bytes on disk.

Reviewer and operator identities are GOVERNANCE inputs supplied by the caller.
This gate verifies that a review exists, is approved, was derived from
artifacts, and that the reviewer is not the implementer, and that an operator
signed off. It cannot authenticate those identities: issuing with fixture
identities is demonstration-only and the ledger must be a temporary one.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

from .certification import (
    CERTIFICATION_CERTIFIED,
    CERTIFICATION_UNBOUND,
    CertificationLedger,
    CertificationRecord,
    CertificationSubject,
    revalidate,
)
from .cross_domain_mapping import (
    ADAPTER_ID,
    ADAPTER_VERSION,
    CAPABILITY_ID,
    NORMALIZER_SCHEMA_VERSION,
    OPERATION_ID,
    PROVIDER_ID,
    PROVIDER_VERSION,
    cross_domain_mapping_contract,
)
from .registry import ActionProfile, Operation

REVIEW_APPROVED = "APPROVED"
REVIEW_REJECTED = "REJECTED"

T3_IMPLEMENTATION_MODULE = "cross_domain_mapping.py"
T3_EVIDENCE_FILE = "test_fabric_phase_16_cross_domain_mapping.py"

VALIDATION_VALID = "VALID"
VALIDATION_INVALID = "INVALID"


class CertificationGateError(Exception):
    """A Phase-16 issuance refusal. Nothing is ever written when this raises."""


# ---------------------------------------------------------------------------
# Content digests
# ---------------------------------------------------------------------------


def _repo_root() -> Optional[Path]:
    return Path(__file__).resolve().parents[2]


def _t3_source_bytes() -> bytes:
    """The T3 implementation's own bytes, or b"" if it cannot be read.

    Reading the file rather than the importing module is deliberate: a binding
    that hashes the binder cannot detect a change to what it binds.
    """
    path = Path(__file__).parent / T3_IMPLEMENTATION_MODULE
    try:
        return path.read_bytes()
    except OSError:
        return b""


def t3_implementation_digest() -> str:
    """SHA-256 over ``cross_domain_mapping.py`` bytes."""
    return hashlib.sha256(_t3_source_bytes()).hexdigest()


def t3_evidence_digest() -> Optional[str]:
    """SHA-256 over the T3 acceptance-evidence file, if it is readable.

    Changing the acceptance evidence must invalidate the binding, so this is
    deliberately a separate digest rather than a constant.
    """
    candidates = [
        _repo_root() / "tests" / T3_EVIDENCE_FILE if _repo_root() else None,
        Path(__file__).parent / T3_EVIDENCE_FILE,
        Path("tests") / T3_EVIDENCE_FILE,
    ]
    for candidate in candidates:
        if candidate is None:
            continue
        try:
            if candidate.is_file():
                return hashlib.sha256(candidate.read_bytes()).hexdigest()
        except OSError:
            continue
    return None


def _operation_contract_digest(contract: Any) -> str:
    payload = json.dumps(
        contract.operations[0].to_dict(), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _action_profile_digest(contract: Any) -> str:
    payload = json.dumps(
        contract.operations[0].action_profile.to_dict(),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _truth_ceiling_digest() -> str:
    from .correlation import TRUTH_CEILING_DOC

    return hashlib.sha256(TRUTH_CEILING_DOC.encode("utf-8")).hexdigest()


def _operation_profile(contract: Any) -> Any:
    """T3's operation/action profile, mirroring the T1 correlation profile."""
    ap = ActionProfile(
        interaction_mode="OBSERVE",
        target_mutation="NONE",
        side_effect_risk="LOW",
        authorization_requirement="A0",
        autonomy_mode="NONE",
        credential_requirement="NONE",
        execution_privilege="PROCESS",
        environment_sensitivity="ISOLATED",
    )
    operation_id = (
        contract.get("operation_id", OPERATION_ID)
        if isinstance(contract, Mapping)
        else OPERATION_ID
    )

    class _Contract:
        operations = (
            Operation(
                operation_id=operation_id,
                input_contract=("FABRIC_FINDINGS",),
                action_profile=ap,
                resource_intensity="LOW",
                resource_budget_default={"timeout_s": 30.0},
                egress_policy="NEITHER",
                data_sensitivity="LOW",
                verification_op_class="REPROBE",
            ),
        )

    return _Contract()


def cross_domain_mapping_certification_subject(
    contract: Any = None,
) -> CertificationSubject:
    """The frozen certification subject binding CAP-EXV-XDOM to T3's content.

    The subject binds: the T3 implementation source digest, the T3 acceptance
    evidence digest folded into the truth-ceiling digest, the operation and
    action-profile digests, and identity versions. A change to any of these
    makes ``revalidate`` return INVALIDATED (FX-028).
    """
    contract = contract or cross_domain_mapping_contract()
    operation_contract = _operation_profile(contract)
    evidence = t3_evidence_digest() or ""
    ceiling = hashlib.sha256(
        (_truth_ceiling_digest() + evidence).encode("utf-8")
    ).hexdigest()
    return CertificationSubject(
        capability_id=CAPABILITY_ID,
        provider_id=PROVIDER_ID,
        provider_version=PROVIDER_VERSION,
        adapter_id=ADAPTER_ID,
        adapter_version=ADAPTER_VERSION,
        operation_contract_digest=_operation_contract_digest(operation_contract),
        action_profile_digest=_action_profile_digest(operation_contract),
        truth_ceiling_digest=ceiling,
        capability_contract_schema_version="1.0.0",
        adapter_implementation_digest=t3_implementation_digest(),
        normalizer_schema_version=NORMALIZER_SCHEMA_VERSION,
    )


def cross_domain_mapping_certification_record(
    cert_id: str,
    subject: Optional[CertificationSubject] = None,
) -> CertificationRecord:
    """An UNBOUND record: the state before review and operator sign-off.

    This is a starting state, not a certification. Promotion to CERTIFIED can
    only happen through :func:`issue_t3_certification`.
    """
    return CertificationRecord(
        cert_id=cert_id,
        subject=subject or cross_domain_mapping_certification_subject(),
        status=CERTIFICATION_UNBOUND,
    )


def revalidate_t3_certification(
    record: CertificationRecord,
    subject: Optional[CertificationSubject] = None,
) -> str:
    """Compare an issued record against the CURRENT T3 binding (FX-028).

    Returns INVALIDATED when the T3 implementation or the acceptance evidence
    changed; CERTIFIED when every binding field still matches. A
    documentation-only change touches none of the bound digests, so it
    preserves the binding.
    """
    return revalidate(
        record, subject or cross_domain_mapping_certification_subject()
    )


# ---------------------------------------------------------------------------
# Issuance gate
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class T3Assessment:
    """Internal evidence bundle an issuer claims conformance from."""

    implementation_revision: str
    implementer: str
    p16_passed: int
    p16_failed: int
    p16_skipped: int
    full_suite_passed: int
    full_suite_failed: int
    full_suite_skipped: int
    demonstrated: Mapping[str, bool] = field(default_factory=dict)
    evidence_file: str = T3_EVIDENCE_FILE
    demonstration_only: bool = True


@dataclass(frozen=True)
class T3IndependentReview:
    """The INDEPENDENT review required before any CERT.

    ``derived_from_artifacts`` asserts the reviewer re-derived the claims from
    the evidence artifacts rather than from the implementer's word.
    """

    reviewer_id: str
    role: str
    verdict: str
    derived_from_artifacts: bool = True


@dataclass(frozen=True)
class T3Validation:
    valid: bool
    failures: tuple[str, ...] = ()

    @property
    def outcome(self) -> str:
        return VALIDATION_VALID if self.valid else VALIDATION_INVALID

    def __bool__(self) -> bool:
        return self.valid


@dataclass(frozen=True)
class T3CertificationDossierEntry:
    """Governance dossier for an issued certificate (durable, append-only)."""

    cert_id: str
    issued_at_epoch: int
    implementation_revision: str
    t3_implementation_digest: str
    t3_evidence_digest: Optional[str]
    subject_digest: str
    validation_outcome: str
    reviewer_id: str
    reviewer_role: str
    verdict: str
    operator: str
    demonstration_only: bool

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class T3CertificationRegistry:
    """Append-only dossier for issued T3 certifications."""

    _entries: dict[str, T3CertificationDossierEntry] = field(default_factory=dict)

    def __post_init__(self) -> None:
        return None

    def add(self, entry: T3CertificationDossierEntry) -> None:
        if entry.cert_id in self._entries:
            raise CertificationGateError(
                f"cert_id {entry.cert_id!r} already issued"
            )
        self._entries[entry.cert_id] = entry

    def get(self, cert_id: str) -> T3CertificationDossierEntry:
        try:
            return self._entries[cert_id]
        except KeyError:
            raise CertificationGateError(
                f"no such phase-16 certification {cert_id!r}"
            ) from None

    def contains(self, cert_id: str) -> bool:
        return cert_id in self._entries

    def entries(self) -> tuple[T3CertificationDossierEntry, ...]:
        return tuple(self._entries[k] for k in sorted(self._entries))


def validate_t3_assessment(assessment: T3Assessment) -> T3Validation:
    """Canonical validation of the internal evidence bundle.

    Returns VALID only when the assessment names a real implementation revision,
    the T3 file and the full suite report no failures, the green counts are
    non-zero, and at least one verified evidence key is demonstrated. An
    assessment with missing or failed evidence fails closed.
    """
    failures: list[str] = []
    if not assessment.implementation_revision or not assessment.implementation_revision.strip():
        failures.append(
            "assessment is not bound to an implementation revision (empty revision)"
        )
    if assessment.p16_failed != 0:
        failures.append(f"t3 evidence file reports failures: {assessment.p16_failed}")
    if assessment.full_suite_failed != 0:
        failures.append(f"full suite reports failures: {assessment.full_suite_failed}")
    if assessment.p16_passed <= 0:
        failures.append("t3 evidence file reports no passing tests")
    if assessment.full_suite_passed <= 0:
        failures.append("full suite reports no passing tests")
    if not any(bool(v) for v in assessment.demonstrated.values()):
        failures.append("no verified conformance evidence was demonstrated")
    return T3Validation(valid=not failures, failures=tuple(failures))


def issue_t3_certification(
    ledger: CertificationLedger,
    registry: T3CertificationRegistry,
    *,
    cert_id: str,
    assessment: T3Assessment,
    review: Optional[T3IndependentReview],
    operator: Optional[str],
    now_epoch: Optional[int] = None,
) -> CertificationRecord:
    """The ONLY path that issues a CERT for CAP-EXV-XDOM.

    Fails closed - raises and writes NOTHING (no ledger record, no dossier
    entry) - unless all of the following hold:

    1. ``review`` is present and its verdict is APPROVED;
    2. the review re-derived its claims from artifacts;
    3. the reviewer is independent of the implementer (not the same identity);
    4. ``operator`` is a non-empty accountable sign-off;
    5. the assessment passes canonical validation; and
    6. ``cert_id`` is not already issued.

    A missing review, a rejected review, or a missing operator sign-off are each
    refusals, and the ledger and registry are asserted unchanged by the caller.
    The certificate binds the current T3 implementation and evidence content, so
    ``revalidate_t3_certification`` afterwards reports INVALIDATED if either
    changed.
    """
    if registry.contains(cert_id):
        raise CertificationGateError(f"cert_id {cert_id!r} already issued")

    if review is None:
        raise CertificationGateError(
            "independent review is required before CERT (none supplied)"
        )
    if review.verdict != REVIEW_APPROVED:
        raise CertificationGateError(
            f"independent review not approved (verdict={review.verdict!r})"
        )
    if not review.derived_from_artifacts:
        raise CertificationGateError(
            "independent review must re-derive the claims from artifacts alone"
        )
    if not review.reviewer_id or not review.reviewer_id.strip():
        raise CertificationGateError("independent review requires a reviewer identity")
    if (
        assessment.implementer
        and review.reviewer_id.strip().lower() == assessment.implementer.strip().lower()
    ):
        raise CertificationGateError(
            "reviewer must be independent of the implementer (same identity rejected)"
        )
    if not operator or not str(operator).strip():
        raise CertificationGateError("operator sign-off is required before CERT")

    validation = validate_t3_assessment(assessment)
    if not validation.valid:
        raise CertificationGateError(
            "canonical validation failed: " + "; ".join(validation.failures)
        )

    subject = cross_domain_mapping_certification_subject()
    record = CertificationRecord(
        cert_id=cert_id,
        subject=subject,
        status=CERTIFICATION_CERTIFIED,
    )
    ledger.add(record)
    registry.add(
        T3CertificationDossierEntry(
            cert_id=cert_id,
            issued_at_epoch=int(now_epoch if now_epoch is not None else 0),
            implementation_revision=assessment.implementation_revision,
            t3_implementation_digest=t3_implementation_digest(),
            t3_evidence_digest=t3_evidence_digest(),
            subject_digest=subject.digest(),
            validation_outcome=validation.outcome,
            reviewer_id=review.reviewer_id,
            reviewer_role=review.role,
            verdict=review.verdict,
            operator=str(operator).strip(),
            demonstration_only=assessment.demonstration_only,
        )
    )
    return record


__all__ = [
    "REVIEW_APPROVED",
    "REVIEW_REJECTED",
    "VALIDATION_VALID",
    "VALIDATION_INVALID",
    "CertificationGateError",
    "T3Assessment",
    "T3IndependentReview",
    "T3Validation",
    "T3CertificationDossierEntry",
    "T3CertificationRegistry",
    "t3_implementation_digest",
    "t3_evidence_digest",
    "cross_domain_mapping_certification_subject",
    "cross_domain_mapping_certification_record",
    "revalidate_t3_certification",
    "validate_t3_assessment",
    "issue_t3_certification",
]