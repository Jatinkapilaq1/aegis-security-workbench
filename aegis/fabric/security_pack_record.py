"""Phase 15 P15-05 - the durable pack assessment record.

This closes the requirement deferred in P15-01 (\"Durable EXV record persistence
for pack assessments (deferred to P15-02)\") and still listed as absent in P15-02
section 7.7, P15-03 section 8.9 and the reconciliation section 10.3. P15-02 was the
named landing slice and did not land it.

It is a **derived artifact**, in the established representation already used by the
investigation discipline decisions, the truth-claim and negative-meaning records and
the other derived engines: ``TARGET_OBSERVATION`` + ``KIND_POSITIVE`` +
``derivation_rule_id`` + ``input_refs``, with a content-derived observation id so a
replay is a store no-op (FX-037). No new record class or kind is introduced.

Separation of modes (the P15-01/P15-02 rule this module obeys)
-------------------------------------------------------------
The pure builder lives here rather than in :mod:`aegis.fabric.security_pack`
because that module has an **exact import-set assertion**
(``tests/test_fabric_phase_15_security_pack_binding.py::TestAC32NoNewPower``) fixing
its imports to ``["__future__", "dataclasses", "typing", "registry", "records",
"types"]``, and because its role is pure aggregation. This module imports the pure
pack module and the record layer; the *application* entry point that opens the
session's store and writes the record lives in
:mod:`aegis.fabric.security_pack_app`, keeping the write path at the application
boundary exactly as P15-03 established.

Identity, and what it is not
----------------------------
A pack assessment is a derived composition, not a capability execution, so the
record does **not** borrow a member's ``execution_ref``/``execution_attempt_id`` as
its own. Its own identity is a namespaced derived-composition ref computed from the
assessment content (session identity + pack identity + composition version + each
member's execution/attempt identity), so:

* a replay of the same assessment under the same member attempts is the same id ->
  ``IDEMPOTENT_NOOP``; and
* a new attempt, a changed member set, or a different session is a different id.

The members' real P15-04 execution/attempt identities are named in ``input_refs``,
so the durable claim remains traceable to the attempts it summarises.

Honesty
-------
Only an assessment with at least one contributing verified member carrying record
evidence may be persisted. A record with no ``evidence_refs`` is refused by the
class-aware envelope for a machine ``TARGET_OBSERVATION``, and inventing evidence to
satisfy it would persist a claim nothing supports - so an evidence-free assessment
yields no durable record at all (the caller reports ``NO_DURABLE_CLAIM``).

Convention: frozen dataclasses (repo idiom), pure functions, no enum.Enum.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Optional

from .records import (
    CLASS_TARGET_OBSERVATION,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    ObservationRecord,
    RECORD_COMMITMENT_DURABLE,
    derive_observation_id,
)
from .security_pack import PackAssessment

# Producer identity of the derived pack-assessment record. Stable forever: it is
# part of the FX-037 observation-id basis, so changing it would fork the identity of
# every pack record written before the change.
PACK_RECORD_PRODUCER_ID = "PROV-EXV-SECURITY-PACK"
PACK_RECORD_ADAPTER_ID = "ADP-EXV-SECURITY-PACK"
PACK_RECORD_PRODUCER_VERSION = "1.0.0"
PACK_RECORD_ADAPTER_VERSION = "1.0.0"
PACK_RECORD_NORMALIZER_SCHEMA_VERSION = "1.0.0"

# The derived-artifact operation identity (conduit registration convention).
PACK_RECORD_CAPABILITY_ID = "CAP-EXV-SECURITY-PACK"
PACK_RECORD_OPERATION_ID = "OP-PACK-ASSESS"

# Read-time marker distinguishing this derived artifact.
PACK_ASSESSMENT_DERIVATION_RULE_ID = "EXV-SECURITY-PACK-ASSESSMENT-1.0"
PACK_ASSESSMENT_RECORD_TYPE = "SECURITY_PACK_ASSESSMENT"

# Namespaced prefixes for the composition's own derived identity. Deliberately not
# ``fabric-execution:`` / capability execution refs: this is a derived composition,
# and confusing it with a capability execution would defeat the P15-04 discrimination.
PACK_COMPOSITION_EXECUTION_PREFIX = "pack-composition:"
PACK_COMPOSITION_ATTEMPT_PREFIX = "pack-composition-attempt:"


class PackRecordError(ValueError):
    """A durable pack claim was requested for an assessment that cannot carry one.

    Raised when there is no contributing verified member, when a contributing member
    is somehow unverified, or when no record evidence exists - the honest answer in
    each case is \"there is no evidence-bearing claim to persist\", never a fabricated
    record.
    """


def _digest(parts: "list[str]") -> str:
    basis = "|".join(parts)
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


def _member_identity_fingerprint(member) -> str:
    """Identity (not outcome) of one member's contribution.

    Terminal state and extent are deliberately **excluded**: they are determined by
    the attempt, and are part of the payload, not the identity basis. Keeping the
    basis to identity is what makes a same-attempt replay a no-op while a same-id
    different-payload write is caught as an ``IntegrityConflictError`` rather than
    silently overwritten (FX-037).
    """
    return "|".join((
        str(member.capability_id),
        str(member.execution_ref or ""),
        str(member.execution_attempt_id or ""),
        "row" if member.contributes else "no",
        "verified" if member.verified else "unverified",
    ))


def composition_identity(assessment: PackAssessment, *, session_ref: str) -> tuple[str, str]:
    """The composition's derived ``(execution_ref, execution_attempt_id)``.

    Deterministic from the assessment content alone, so replay yields the same pair
    and any changed member/attempt/session yields a different pair.
    """
    fingerprints = sorted(
        _member_identity_fingerprint(m) for m in assessment.members
    )
    execution_ref = PACK_COMPOSITION_EXECUTION_PREFIX + _digest([
        session_ref,
        assessment.pack_id,
        assessment.composition_version,
        *fingerprints,
    ])

    contributions = sorted(
        f"{m.execution_ref}#{m.execution_attempt_id}"
        for m in assessment.members
        if m.verified and m.contributes
    )
    attempt_id = PACK_COMPOSITION_ATTEMPT_PREFIX + _digest([execution_ref, *contributions])
    return execution_ref, attempt_id


def durable_claim_available(assessment: PackAssessment) -> bool:
    """Whether an assessment may be persisted as a durable claim.

    True only when at least one verified member genuinely contributes **and** the
    assessment carries record evidence. `assess_pack_for_session` assesses with
    ``require_verified=True``, so a contributing member is a verified one there; the
    builder re-checks rather than trusting that.
    """
    return assessment.contributing_count >= 1 and bool(assessment.record_ref_union)


def build_pack_assessment_record(
    assessment: PackAssessment,
    *,
    session_ref: str,
    produced_at_utc: Optional[datetime] = None,
) -> ObservationRecord:
    """Build the durable derived record for a verified pack assessment.

    Pure: no store, no session, no I/O. Raises :class:`PackRecordError` if the
    assessment cannot honestly carry a durable claim (see :func:`durable_claim_available`).
    """
    contributing = [m for m in assessment.members if m.contributes]
    unverified = [m.capability_id for m in contributing if not m.verified]
    if unverified:
        raise PackRecordError(
            f"refusing a durable claim: contributing member(s) not verified: "
            f"{', '.join(sorted(unverified))}"
        )
    if not durable_claim_available(assessment):
        raise PackRecordError(
            "refusing a durable claim: no contributing verified member with record "
            "evidence to persist"
        )

    execution_ref, attempt_id = composition_identity(assessment, session_ref=session_ref)

    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=attempt_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id=PACK_RECORD_PRODUCER_ID,
        producer_version=PACK_RECORD_PRODUCER_VERSION,
        local_record_key=assessment.pack_id,
    )

    # The members' real P15-04 attempt identities, so the durable claim is traceable
    # to the attempts it summarises rather than to the composition ref alone.
    input_refs = tuple(sorted(
        f"{m.execution_ref}#{m.execution_attempt_id}"
        for m in assessment.members
        if m.execution_ref or m.execution_attempt_id
    ))

    payload = {
        "record_type": PACK_ASSESSMENT_RECORD_TYPE,
        "pack_id": assessment.pack_id,
        "pack_name": assessment.pack_name,
        "composition_version": assessment.composition_version,
        "domains": list(assessment.domains),
        "member_count": assessment.member_count,
        "contributing_count": assessment.contributing_count,
        "pack_extent": assessment.pack_extent,
        "covers_declared_members": assessment.covers_declared_members,
        "record_ref_union": list(assessment.record_ref_union),
        "non_contributing": [
            {"capability_id": capability_id, "reason": reason}
            for capability_id, reason in assessment.non_contributing
        ],
        "members": [m.to_dict() for m in assessment.members],
    }

    return ObservationRecord(
        observation_id=observation_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=produced_at_utc or datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=PACK_RECORD_CAPABILITY_ID,
        operation_id=PACK_RECORD_OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=attempt_id,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        provider_id=PACK_RECORD_PRODUCER_ID,
        adapter_id=PACK_RECORD_ADAPTER_ID,
        provider_version=PACK_RECORD_PRODUCER_VERSION,
        adapter_version=PACK_RECORD_ADAPTER_VERSION,
        normalizer_schema_version=PACK_RECORD_NORMALIZER_SCHEMA_VERSION,
        evidence_refs=tuple(assessment.record_ref_union),
        partial_flag=not assessment.covers_declared_members,
        limitations=tuple(
            f"{capability_id}:{reason}"
            for capability_id, reason in assessment.non_contributing
        ),
        truth_authority_ceiling="derived",
        derivation_rule_id=PACK_ASSESSMENT_DERIVATION_RULE_ID,
        input_refs=input_refs,
        semantic_payload=payload,
    )
