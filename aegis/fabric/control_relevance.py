"""Declared framework-qualified control relevance (P17-01, atlas ``CAP-COM-VIEW``).

This module is the missing dependency §6.10 of
``docs/fabric_phase_17_compliance_intelligence_status.md`` records: a **declared**
relationship from a capability's operation to the compliance control whose subject
matter that operation's test examines.

It is a declaration, not a discovery. Nothing here infers, classifies, matches or
guesses. The catalogue below is authored, versioned and reviewable, and the
producer applies it from the operation's own identity at record-commit time.

**The discipline is Phase 16's, not a new one.** ``cross_domain_mapping.py:25-29``
derives a mapping only from a *declared* identifier carried in the source record's
payload, with "no fuzzy matching, no similarity score, and no name-based fallback
anywhere in this file, by design". Phase 15's ``security_pack`` treats a derived
assessment as "a declared composition, not an outcome". This module is the same
rule applied to compliance controls.

**The one rule that matters most: a caller cannot ask for a control.**
``declare_tested_control`` takes an ``operation_id`` and a payload. It has no
parameter through which a requested control could arrive, and it never reads one
out of the payload it is given. A caller that asks "is A.8.24 tested?" therefore
gets an answer derived from what the capability declared when it committed the
record, which is the only ordering in which the answer means anything. Stamping a
control onto evidence because the caller asked about it is the defect this module
exists to make impossible.

**What a declaration does not claim.** That the control is satisfied. That the
framework is covered. That the capability is the only one that examines the
control's subject matter. A declaration says a test that examines that subject
matter ran, and nothing more; whether the control operates effectively is a
different question that this codebase does not answer and does not claim to.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

from .truth_ledger import (
    TESTED_CONTROL_PAYLOAD_KEY,
    TESTED_CONTROL_SCOPE_PAYLOAD_KEY,
)

#: Derivation-rule id recorded on every declared relevance decision, so a stamped
#: control can always be traced to the rule that placed it.
CONTROL_RELEVANCE_RULE_ID = "COM-CONTROL-RELEVANCE-1.0"

#: Review status of the catalogue. A declaration is AUTHORED on judgement; nobody
#: accountable for a framework has signed these off, and nothing in this repository
#: records such a sign-off. Naming that explicitly is what keeps an authored
#: relationship from being read downstream as an established one.
#:
#: A future reviewed grounding must be able to *improve* on this — vendoring control
#: text and adding review are the intended path off this value, not something this
#: constant is meant to make impossible. What must not happen is the absence of
#: review being quietly dropped from the record.
REVIEW_STATUS_UNREVIEWED_AUTHORED = "UNREVIEWED_AUTHORED"


@dataclass(frozen=True)
class ControlRelevanceDeclaration:
    """One authored claim: this operation's test examines that control's subject.

    ``rationale`` is required rather than optional. A mapping with no stated reason
    is indistinguishable from a mapping somebody wanted to exist, which is the
    failure mode this module is guarding against, so the dataclass will not build
    one.

    ``authoritative_source`` cites where the control and its subject matter come
    from. It is a citation, NOT an in-tree authority: no control catalogue or
    control text is vendored in this repository, so nothing here can be checked
    against a local copy of the standard. That limitation is recorded per
    declaration rather than left implicit, because a mapping whose only support is
    an unread-in-repo citation is weaker than it looks and should be reviewed as
    such.

    ``bounded_scope`` states what the operation examines, and is stamped into the
    committed record as the disclosure that travels with the ``TESTED`` label. It
    exists because "bears on this control's subject matter" and "this control was
    tested" are different claims, and only the first is defensible from what a
    single operation observes.
    """

    operation_id: str
    control_key: str
    rationale: str
    authoritative_source: str
    bounded_scope: str
    review_status: str


# The catalogue. One entry today.
#
# AUTHORED, not derived and not approved: this mapping is a taxonomy claim written
# here on the author's own judgement. It has not been reviewed or signed off by
# anyone accountable for ISO 27001, and nothing in this repository records such an
# approval. Anyone consuming a `TESTED` label derived from it should read it as
# "this operation declares it examines that subject matter", which is a weaker
# statement than "the control was tested" and is disclosed as such on every row.
#
# Growing this table is a governance act, not a refactor: each addition asserts
# that a capability's test genuinely examines a control's subject matter, and that
# assertion should be reviewed by someone accountable for the framework rather than
# inferred from whichever finding types an engine happens to emit.
#
# Deliberately ABSENT: any ``soc2`` entry. Cross-framework qualification is tested
# against a control that genuinely has no declaration here, so the refusal case
# proves qualification works rather than proving two spellings of one id diverge.
_DECLARATIONS: tuple[ControlRelevanceDeclaration, ...] = (
    ControlRelevanceDeclaration(
        operation_id="OP-CRP-CERT-INVENTORY",
        control_key="iso27001:A.8.24",
        rationale=(
            "A certificate and key inventory examines whether cryptographic "
            "controls are correctly deployed: key size and curve, signature "
            "algorithm, expiry, self-signed status. That is the subject matter of "
            "ISO 27001:2022 A.8.24 'Use of cryptographic controls'. It does not "
            "establish that the control operates effectively, only that the "
            "subject matter was examined under an authoritative mode."
        ),
        authoritative_source=(
            "ISO/IEC 27001:2022 Annex A, control A.8.24 'Use of cryptographic "
            "controls'. CITATION ONLY: the standard is not vendored in this "
            "repository and no control text or catalogue exists under aegis/, "
            "config/ or data/, so this mapping cannot be verified against a local "
            "copy of the control. Note also that aegis/compliance/__init__.py:9 "
            "labels the same id 'Use of cryptography', a different title for the "
            "same identifier; that table is quarantined legacy and is not the "
            "authority for this entry, but the discrepancy is recorded rather than "
            "silently resolved."
        ),
        bounded_scope=(
            "PARTIAL SCOPE. Establishes only that the subject matter of "
            "iso27001:A.8.24 was examined under an authoritative mode: key size "
            "and curve, signature algorithm, expiry, self-signed status of "
            "observed certificates. Does NOT establish that A.8.24 is satisfied, "
            "that it operates effectively, or that the control was tested as a "
            "whole: this operation observes deployed key material, not key "
            "management lifecycle, usage policy, or organisational practice."
        ),
        review_status=REVIEW_STATUS_UNREVIEWED_AUTHORED,
    ),
)

_BY_OPERATION: Mapping[str, ControlRelevanceDeclaration] = {
    declaration.operation_id: declaration for declaration in _DECLARATIONS
}


def declared_relevance(operation_id: str) -> Optional[ControlRelevanceDeclaration]:
    """The declaration for ``operation_id``, or ``None`` if it declares nothing.

    ``None`` is the common and entirely normal answer. An operation with no
    declaration produces records that ran and are relevant to no control, which the
    view reports as ``EVIDENCE_GAP_NOT_TESTED`` rather than guessing a mapping.
    """
    return _BY_OPERATION.get(operation_id)


def declare_tested_control(
    operation_id: str,
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    """Return ``payload`` with this operation's declared control attached.

    Deterministic and total: the same ``operation_id`` always yields the same
    ``tested_control_key``, and an operation with no declaration yields ``payload``
    unchanged. There is no code path in this module that consults a caller for the
    control, inspects the payload's existing control value, or derives a control
    from the payload's content.

    The payload is copied rather than mutated so the record's semantic payload is
    final *before* ``RecordStore.put`` derives its digest — the declaration and its
    scope disclosure are therefore inside the committed provenance, not bolted on
    beside it.
    """
    declaration = declared_relevance(operation_id)
    enriched = dict(payload)
    if declaration is None:
        return enriched
    enriched[TESTED_CONTROL_PAYLOAD_KEY] = declaration.control_key
    enriched["control_relevance_rule_id"] = CONTROL_RELEVANCE_RULE_ID
    # The bounded scope is stamped alongside the key because it is what stops the
    # key from being over-read. A control relationship without a stated scope cannot
    # establish testing at all: see truth_ledger.TESTING_REASON_NO_SCOPE_DISCLOSURE.
    enriched[TESTED_CONTROL_SCOPE_PAYLOAD_KEY] = declaration.bounded_scope
    return enriched


def declared_controls() -> tuple[ControlRelevanceDeclaration, ...]:
    """The whole catalogue, for inspection and for tests that pin its contents."""
    return _DECLARATIONS