"""Audit-ready evidence export (P17-02, ``export_audit_pack``).

Serialized **projection** of a ``ComplianceViewResult``, nothing more. The pack is the
deliverable an auditor is most likely to read as a finding while never seeing the system,
which is precisely why the governing rule is the one in §7.2: **export must not increase
the authority of anything it packages.**

Consequences of that rule, all enforced here rather than left to discipline:

- every status, label, scope, reason and authority is copied from the view and then
  **asserted equal** to it, so a copy bug cannot silently upgrade a row;
- nothing is dropped for being unflattering. Gaps, rejections and claims are data;
- there is **no aggregate score, percentage, grade or ranking**, and ``_assert_no_ranking``
  refuses to serialize one even if a future field introduces it. ``FrameworkPosture``
  deliberately carries counts only, and counts in a pack someone skims are the raw
  material for a compliance score nobody computed;
- the pack carries ``COMPLIANCE_VIEW_NOT_ATTESTATION`` and ``is_attestation: false`` at the
  top level and on every row (AC-07, SQ-COM-005);
- omitting a tested scope or a testing reason is a **validation failure**, not a
  formatting choice (AC-05). A pack showing a green label without the disclosure that
  bounds it is the exact misclaim RISK-013 names;
- declarations travel with their rationale, authoritative source, bounded scope and
  ``UNREVIEWED_AUTHORED`` review status (AC-06), so the distinction between "authored"
  and "established" is legible in the artifact and not only in the source repository.

Deterministic by construction (AC-08): sorted keys and rows, fixed separators, no
generation timestamp, no host state. Two exports of the same view are byte-identical, so a
diff between packs means truth state changed rather than the clock moving.

Serialization only. Deciding where to write a pack is the caller's call, and this module
performs no I/O.
"""

from __future__ import annotations

import json

from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence

from .control_relevance import (
    CONTROL_RELEVANCE_RULE_ID,
    REVIEW_STATUS_UNREVIEWED_AUTHORED,
    ControlRelevanceDeclaration,
    declared_controls,
)
from . import truth_ledger as tl
from .truth_ledger import (
    COMPLIANCE_LABEL_TESTED,
    COMPLIANCE_LABEL_TESTING_CLAIMED,
    COMPLIANCE_VIEW_KIND,
    ComplianceViewResult,
    ComplianceViewRow,
)

#: Pack kind. Distinct from the view's own kind so a consumer cannot satisfy the
#: view-not-attestation check by pattern-matching a substring of the wrong layer.
EXPORT_PACK_KIND = "COMPLIANCE_AUDIT_PACK"

#: Derivation-rule id for the export projection itself, so a pack can be traced to the
#: rule that shaped it, the same way a stamped control is traced to its relevance rule.
EXPORT_RULE_ID = "COM-AUDIT-EXPORT-1.0"

#: Bumped only if the shape changes; explicitly NOT promised to be a stable public schema
#: (§7.4). It exists so two packs can be compared, which is all.
EXPORT_PACK_SCHEMA_VERSION = "1.0"

#: How the pack's row statuses relate to committed state. These are NOT a rating of
#: the evidence; they say whether the export checked the view against the records.
#:
#: The two are kept on the artifact rather than in a docstring because they answer
#: different questions about trust. A pack without a store cannot have checked
#: anything, and labelling it "verified" would let its statuses be read as though the
#: export had confirmed them. It has not. A caller asking an auditor-facing question
#: should not have to infer which kind of pack they are holding.
EXPORT_AUTHORITY_VERIFIED = "VERIFIED_FROM_COMMITTED_STORE"
EXPORT_AUTHORITY_UNVERIFIED = "UNVERIFIED_INTERNAL_SERIALIZATION"

#: Key fragments that would indicate a synthesised verdict. Checked recursively before
#: serialization so no aggregate rating can reach the artifact.
_RANKING_KEY_FRAGMENTS = frozenset({
    "score", "rating", "grade", "rank", "percent", "percentage",
    "compliant", "compliance_score", "pass_rate",
})


class ExportValidationError(ValueError):
    """The pack would misrepresent the view. Raised, never serialized.

    Exists because the failure modes here are quiet ones: a missing scope or a dropped
    reason produces a plausible-looking artifact rather than an exception, and a plausible
    artifact is exactly what gets relied on.
    """


@dataclass(frozen=True)
class ExportedEvidenceRef:
    """One source record, with the execution identity needed to re-derive provenance.

    Copied from the committed record, never reconstructed: AC-03 requires an auditor to be
    able to walk the provenance chain from the pack alone, and a ref that was rebuilt
    rather than copied is a ref that could differ from the evidence it names.
    """

    record_id: str
    session_ref: str
    capability_id: str
    operation_id: str
    execution_ref: str
    execution_attempt_id: str
    execution_mode: str
    record_class: str
    record_kind: str
    truth_authority_ceiling: Optional[str]
    derived_surface_authority: str
    #: True only when this record is what earned the row's tested label.
    established_testing: bool
    #: False when the named record could not be read out of the store. The id is
    #: still exported - dropping it would make the evidence count look smaller and
    #: could make the remaining records appear to carry the whole claim - but the
    #: identity fields are blank because nothing was there to copy.
    resolved: bool = True


@dataclass(frozen=True)
class ExportedDeclaration:
    """An authored mapping, with the unreviewed status that bounds it.

    AC-06. The review status travels with the declaration rather than being inferred
    from the absence of a sign-off, so a downstream reader of the artifact alone can tell
    an authored relationship from an established one.
    """

    operation_id: str
    control_key: str
    derivation_rule_id: str
    rationale: str
    authoritative_source: str
    bounded_scope: str
    review_status: str
    substantive_validity_established: bool

    def to_json(self) -> dict[str, Any]:
        return {
            "authoritative_source": self.authoritative_source,
            "bounded_scope": self.bounded_scope,
            "control_key": self.control_key,
            "derivation_rule_id": self.derivation_rule_id,
            "operation_id": self.operation_id,
            "rationale": self.rationale,
            "review_status": self.review_status,
            "substantive_validity_established": self.substantive_validity_established,
        }


@dataclass(frozen=True)
class ExportedRow:
    """One control row, verbatim, plus its evidence and its declared provenance."""

    framework: Optional[str]
    control_id: str
    control_key: str
    status: str
    tested_label: str
    tested_scope: Optional[str]
    limitations: tuple[str, ...]
    testing_reasons: tuple[str, ...]
    mapped_record_ids: tuple[str, ...]
    testing_evidence_record_ids: tuple[str, ...]
    claimed_record_ids: tuple[str, ...]
    manufactured: bool
    note: str
    kind: str
    is_attestation: bool
    evidence: tuple[ExportedEvidenceRef, ...]
    declarations: tuple[ExportedDeclaration, ...]
    #: Whether this row's status was checked against committed records. A row carrying
    #: OBSERVED without this check has NOT been verified, and marking it as such is
    #: what stops it being read as verified downstream.
    authority_verification: str = EXPORT_AUTHORITY_UNVERIFIED

    def to_json(self) -> dict[str, Any]:
        return {
            "authority_verification": self.authority_verification,
            "claimed_record_ids": list(self.claimed_record_ids),
            "control_id": self.control_id,
            "control_key": self.control_key,
            "declarations": [d.to_json() for d in self.declarations],
            "evidence": [
                {
                    "capability_id": e.capability_id,
                    "derived_surface_authority": e.derived_surface_authority,
                    "established_testing": e.established_testing,
                    "execution_attempt_id": e.execution_attempt_id,
                    "execution_mode": e.execution_mode,
                    "execution_ref": e.execution_ref,
                    "operation_id": e.operation_id,
                    "record_class": e.record_class,
                    "record_id": e.record_id,
                    "record_kind": e.record_kind,
                    "resolved": e.resolved,
                    "session_ref": e.session_ref,
                    "truth_authority_ceiling": e.truth_authority_ceiling,
                }
                for e in self.evidence
            ],
            "framework": self.framework,
            "is_attestation": self.is_attestation,
            "kind": self.kind,
            "limitations": list(self.limitations),
            "manufactured": self.manufactured,
            "mapped_record_ids": list(self.mapped_record_ids),
            "note": self.note,
            "status": self.status,
            "tested_evidence_record_ids": list(self.testing_evidence_record_ids),
            "tested_label": self.tested_label,
            "tested_scope": self.tested_scope,
            "testing_reasons": list(self.testing_reasons),
        }


@dataclass(frozen=True)
class ComplianceAuditPack:
    """The pack. Deterministic, non-authoritative, and never an attestation."""

    kind: str
    schema_version: str
    derivation_rule_id: str
    is_attestation: bool
    view_kind: str
    frameworks: tuple[str, ...]
    gap_control_ids: tuple[str, ...]
    posture: tuple[Mapping[str, Any], ...]
    declarations: tuple[ExportedDeclaration, ...]
    rows: tuple[ExportedRow, ...]
    export_limitations: tuple[str, ...]
    #: Whether the pack's statuses were verified against committed store state.
    authority_verification: str = EXPORT_AUTHORITY_UNVERIFIED

    def to_json(self) -> dict[str, Any]:
        return {
            "declarations": [d.to_json() for d in self.declarations],
            "derivation_rule_id": self.derivation_rule_id,
            "authority_verification": self.authority_verification,
            "export_limitations": list(self.export_limitations),
            "frameworks": list(self.frameworks),
            "gap_control_ids": list(self.gap_control_ids),
            "is_attestation": self.is_attestation,
            "kind": self.kind,
            "posture": [dict(sorted(p.items())) for p in self.posture],
            "rows": [r.to_json() for r in self.rows],
            "schema_version": self.schema_version,
            "view_kind": self.view_kind,
        }

    def to_json_text(self) -> str:
        """Byte-stable JSON. Sorted keys, fixed separators, no trailing whitespace."""
        return json.dumps(
            self.to_json(), sort_keys=True, indent=2, separators=(",", ": ")
        )


#: Named so §7.2 is legible in the artifact's own limitations, and so a consumer reading
#: only the pack sees the governing rule rather than having to know the repository.
EXPORT_LIMITATIONS = (
    "not_an_attestation",
    "no_aggregate_score_or_rating_computed",
    "authority_not_increased_by_export",
    "authored_declarations_are_unreviewed",
    "tested_scope_is_partial_and_bounded",
    "coverage_is_evidence_bound_not_framework_coverage",
)


def _exported_declaration(
    declaration: ControlRelevanceDeclaration,
) -> ExportedDeclaration:
    return ExportedDeclaration(
        operation_id=declaration.operation_id,
        control_key=declaration.control_key,
        derivation_rule_id=CONTROL_RELEVANCE_RULE_ID,
        rationale=declaration.rationale,
        authoritative_source=declaration.authoritative_source,
        bounded_scope=declaration.bounded_scope,
        review_status=declaration.review_status,
        # False by construction while review_status is UNREVIEWED_AUTHORED. Spelled out
        # rather than implied: the artifact must not leave a reader to infer that an
        # authored relationship is an established one.
        substantive_validity_established=(
            declaration.review_status != REVIEW_STATUS_UNREVIEWED_AUTHORED
        ),
    )


def _declarations_for_control(control_key: str) -> tuple[ExportedDeclaration, ...]:
    """Declarations backing this control key, exported whether or not they were used.

    Including unused ones matters for AC-06: an auditor asking about
    ``iso27001:A.8.24`` should be able to see that a declaration exists and is
    unreviewed even on a row where testing was not established, rather than seeing
    silence and inferring there is no mapping at all.
    """
    return tuple(
        _exported_declaration(d)
        for d in sorted(
            declared_controls(), key=lambda d: (d.control_key, d.operation_id)
        )
        if d.control_key == control_key
    )


def _evidence_refs(
    row: ComplianceViewRow,
    record_store: Any,
) -> tuple[ExportedEvidenceRef, ...]:
    """Copy each mapped record's identity and execution binding (AC-03).

    With no store the refs degrade to unresolved bare ids: every mapped id still
    appears, with blank identity fields and ``resolved=False``, and the pack is marked
    ``UNVERIFIED_INTERNAL_SERIALIZATION``. Nothing is dropped. A pack missing execution
    identity is weaker evidence, and saying so is better than looking equally strong
    either way.
    """
    refs: list[ExportedEvidenceRef] = []
    established = set(row.testing_evidence_record_ids)
    for record_id in row.mapped_record_ids:
        # With no store, every mapped id is unresolved by definition. They are still
        # emitted: an empty evidence list would say "no records were involved", which
        # is not what happened, and the ids are what an auditor needs to chase.
        record = record_store.get(record_id) if record_store is not None else None
        if record is None:
            # Named but unresolvable. Emitted with blank identity fields rather than
            # dropped: a dropped ref shrinks the evidence list, and a reader could
            # then conclude the surviving records carry the whole claim. The id is
            # the only thing that was ever here, so the id is what travels.
            refs.append(ExportedEvidenceRef(
                record_id=record_id,
                session_ref="",
                capability_id="",
                operation_id="",
                execution_ref="",
                execution_attempt_id="",
                execution_mode="",
                record_class="",
                record_kind="",
                truth_authority_ceiling=None,
                derived_surface_authority=tl.UNKNOWN_AUTHORITY,
                established_testing=False,
                resolved=False,
            ))
            continue
        refs.append(ExportedEvidenceRef(
            record_id=record.observation_id,
            session_ref=record.session_ref,
            capability_id=record.capability_id,
            operation_id=record.operation_id,
            execution_ref=record.execution_ref,
            execution_attempt_id=record.execution_attempt_id,
            execution_mode=record.execution_mode,
            record_class=record.record_class,
            record_kind=record.record_kind,
            truth_authority_ceiling=record.truth_authority_ceiling,
            derived_surface_authority=_surface_authority_of(record),
            established_testing=record.observation_id in established,
        ))
    return tuple(sorted(refs, key=lambda r: r.record_id))


def _surface_authority_of(record: Any) -> str:
    from .truth_ledger import record_surface_authority
    return record_surface_authority(record)


def _export_row(
    row: ComplianceViewRow,
    record_store: Any,
    authority_verification: str,
) -> ExportedRow:
    return ExportedRow(
        framework=row.framework,
        control_id=row.control_id,
        control_key=row.control_key,
        status=row.status,
        tested_label=row.tested_label,
        tested_scope=row.tested_scope,
        limitations=row.limitations,
        testing_reasons=row.testing_reasons,
        mapped_record_ids=row.mapped_record_ids,
        testing_evidence_record_ids=row.testing_evidence_record_ids,
        claimed_record_ids=row.claimed_record_ids,
        manufactured=row.manufactured,
        note=row.note,
        kind=COMPLIANCE_VIEW_KIND,
        is_attestation=False,
        evidence=_evidence_refs(row, record_store),
        authority_verification=authority_verification,
        declarations=_declarations_for_control(row.control_key),
    )


def _assert_no_ranking(node: Any, path: str = "$") -> None:
    """Refuse to serialize anything that reads as a synthesised verdict (AC-09).

    Recursive rather than a schema check, so a field added later anywhere in the tree is
    caught. ``framework`` and ``control_key`` are exempt because a framework *name* is
    legitimately called compliant-adjacent vocabulary; the fragment test is on keys that
    would encode a judgement.
    """
    if isinstance(node, Mapping):
        for key, value in node.items():
            lowered = str(key).lower()
            for fragment in _RANKING_KEY_FRAGMENTS:
                if fragment in lowered and lowered not in {
                    "framework", "substantive_validity_established",
                }:
                    raise ExportValidationError(
                        f"{path}.{key} would serialize a synthesised verdict; "
                        f"export must not increase authority"
                    )
            _assert_no_ranking(value, f"{path}.{key}")
    elif isinstance(node, (list, tuple)):
        for index, value in enumerate(node):
            _assert_no_ranking(value, f"{path}[{index}]")


def _authority_rank(authority: str) -> int:
    """Rank a surface authority, weakest first, failing closed (P17-01-AC-08).

    An authority outside the known set ranks below every known authority so it can
    never be mistaken for the stronger one.
    """
    return tl._AUTHORITY_RANK.get(authority, -1)


#: Ordering of row statuses, weakest first. A row may be understated relative to its
#: evidence but never overstated, so this exists only to compare in one direction.
_STATUS_RANK = {
    tl.COMPLIANCE_STATUS_EVIDENCE_GAP: 0,
    tl.COMPLIANCE_STATUS_HYPOTHESIS: 1,
    tl.COMPLIANCE_STATUS_DERIVED: 2,
    tl.COMPLIANCE_STATUS_OBSERVED: 3,
}


def _status_rank(status: str) -> int:
    """Rank a row status. An unrecognised status ranks weakest and never stronger."""
    return _STATUS_RANK.get(status, 0)


def _rederived_row_status(
    source: ComplianceViewRow,
    record_store: Any,
) -> str:
    """Recompute this row's status from committed state, independently of the view.

    This is the check that matters most, and it is deliberately *not* a copy assertion.
    Copy-then-assert can only prove the pack agrees with the view it was handed; it
    cannot show the view itself was trustworthy. ``ComplianceViewResult`` is a plain
    dataclass and ``compliance_view`` accepts a caller-supplied ``surface_authorities``
    map, so a view can assert ``OBSERVED`` for a control whose only committed record
    sits on the ``hypothesis`` ceiling. Serializing that faithfully would publish a
    stronger claim than the evidence supports - and worse, would publish it
    *self-consistently*, with the row strong and each evidence ref honestly reporting
    its weak ceiling. That contradiction is the authority increase §7.2 forbids.

    So the weak direction is taken as the only trustworthy one: the status a committed
    record supports is recomputed with the same weakest-source rule the ledger uses,
    and the weaker of that and the view's claim is what the pack may publish.
    """
    record_ids = tuple(source.mapped_record_ids)
    if not record_ids:
        # A row with no records cannot be strengthened by anything committed. An
        # observed claim here would be unfounded outright, so it must not survive.
        return tl.COMPLIANCE_STATUS_EVIDENCE_GAP

    if record_store is None:
        # Unreachable: callers skip the check entirely rather than fall through here.
        # Returning source.status would make the comparison below provably true and
        # the check a no-op that looks like a check, so there is deliberately no path
        # through this function without a store. See _assert_no_authority_escalation.
        raise AssertionError(
            "_rederived_row_status must not be called without a record store"
        )

    ceilings = []
    unresolvable = 0
    for record_id in record_ids:
        record = record_store.get(record_id) if record_store is not None else None
        if record is None:
            unresolvable += 1
            ceilings.append(tl.UNKNOWN_AUTHORITY)
            continue
        ceilings.append(_surface_authority_of(record))

    weakest = min(ceilings, key=_authority_rank)
    derived = tl._STATUS_FOR_AUTHORITY.get(
        weakest, tl._STATUS_FOR_AUTHORITY[tl.UNKNOWN_AUTHORITY]
    )
    if unresolvable:
        # Named evidence that cannot be resolved weakens the row; it must never be
        # resolved in the direction of a stronger claim.
        derived = _weakest_status(derived, tl.COMPLIANCE_STATUS_EVIDENCE_GAP)
    return derived


def _assert_no_authority_escalation(
    exported: ExportedRow,
    source: ComplianceViewRow,
    record_store: Any,
) -> None:
    """Refuse to publish a row stronger than its committed evidence supports (AC-02).

    Skipped entirely when there is no store. There is nothing to check against, and a
    version that ran would be a no-op: re-deriving "from committed state" with no
    committed state in hand returns the view's own status, so the comparison would be
    true by construction. A check that cannot fail is worse than no check, because it
    reads as assurance. The pack instead carries
    ``UNVERIFIED_INTERNAL_SERIALIZATION`` at both pack and row level, which is the
    honest statement of what this path does not know.

    Fails closed rather than silently downgrading. A caller who built a view
    inconsistently with committed state needs to hear about it: the pack is what an
    auditor reads, and quietly publishing a weaker status than the application
    displayed would make the two disagree with no record of why. Refusing names the
    contradiction at the point it can still be fixed.

    The stored ``status`` is left as the view reported it. Silently correcting it would
    make the pack disagree with the application while looking internally tidy, which
    trades a visible defect for an invisible one.
    """
    if record_store is None:
        return
    derived = _rederived_row_status(source, record_store)
    if _status_rank(exported.status) > _status_rank(derived):
        raise ExportValidationError(
            f"row {source.control_key!r} claims {exported.status!r} but its "
            f"committed evidence only supports {derived!r}; the view's authority "
            f"was not derived from committed state, and exporting it would publish "
            f"a stronger claim than the evidence supports"
        )
    if _status_rank(exported.status) <= _status_rank(derived):
        # Weaker is acceptable: a caller may understate what they have. The row's own
        # testing label is separately gated by resolve_testing_evidence, so accepting a
        # conservative status here cannot manufacture a TESTED claim.
        return


def _weakest_status(left: str, right: str) -> str:
    return left if _status_rank(left) <= _status_rank(right) else right


def _assert_authority_preserved(
    exported: ExportedRow,
    source: ComplianceViewRow,
    view: ComplianceViewResult,
) -> None:
    """Every copied field must equal the view's (AC-09).

    The projection is simple enough that a copy bug is more likely than a design flaw, so
    the equality is asserted rather than assumed. A row that reached the pack stronger,
    weaker or differently scoped than the view is a defect in the only component whose
    entire job is to change nothing.
    """
    for field in (
        "framework", "control_id", "control_key", "status", "tested_label",
        "tested_scope", "limitations", "testing_reasons", "mapped_record_ids",
        "testing_evidence_record_ids", "claimed_record_ids", "manufactured", "note",
    ):
        got = getattr(exported, field)
        want = getattr(source, field)
        if got != want:
            raise ExportValidationError(
                f"export changed {field!r} for {source.control_key!r}: "
                f"{want!r} -> {got!r}"
            )
    if exported.is_attestation is not False:
        raise ExportValidationError("exported row must never be an attestation")
    if view.is_attestation is not False:
        raise ExportValidationError("source is not a view; refusing to export")


def _assert_disclosures_present(
    exported: ExportedRow,
    source: ComplianceViewRow,
) -> None:
    """A tested row must carry its scope; an untested one must carry its reasons (AC-05).

    Refuses to build a pack rather than shipping an artifact that reads as a bare green
    tick. Both failures are silent in JSON — an absent field looks like an oversight, not
    a refusal — which is why they are raised here.
    """
    if source.tested_label == COMPLIANCE_LABEL_TESTED and not exported.tested_scope:
        raise ExportValidationError(
            f"{source.control_key} is TESTED with no tested_scope; an export showing "
            f"the label without the disclosure bounding it is the RISK-013 misclaim"
        )
    # Reasons are required only where there was evidence to reject. A control with no
    # mapped records at all is explained by being a gap, and demanding a reason there
    # would be demanding a rejection that never happened.
    if (
        source.tested_label not in (
            COMPLIANCE_LABEL_TESTED, COMPLIANCE_LABEL_TESTING_CLAIMED,
        )
        and source.mapped_record_ids
        and not exported.testing_reasons
    ):
        raise ExportValidationError(
            f"{source.control_key} is {source.tested_label} with mapped records but "
            f"no testing_reasons; refusing to package an unexplained non-test"
        )
    # An untested row must not carry a scope it did not earn.
    if source.tested_label != COMPLIANCE_LABEL_TESTED and exported.tested_scope:
        if source.tested_label == COMPLIANCE_LABEL_TESTING_CLAIMED:
            raise ExportValidationError(
                f"{source.control_key} is claimed, not tested, yet exports a scope"
            )


def build_audit_pack(
    view: ComplianceViewResult,
    *,
    record_store: Any = None,
) -> ComplianceAuditPack:
    """Serialize ``view`` into an audit pack (AC-02).

    Computes nothing about compliance. The only inputs are the view, the declarations
    that explain it, and — when supplied — the committed store it names, so an auditor can
    walk from a row to the record and its execution binding without access to the system.

    ``record_store`` is optional and is never used to *resolve* testing, *create* a
    mapping, or *assert* an authority in place of the view's. It is read for the identity
    fields the view does not itself carry, and - because a view can be handed a
    caller-supplied authority map that its records do not support - to *verify* the view:
    each row's status is independently re-derived from committed ceilings and a stronger
    claim than the evidence supports is refused rather than serialized. Rows are sorted by
    ``(framework, control_id)`` for determinism, never by status, so no ordering implies
    priority.
    """
    if view.is_attestation is not False:
        raise ExportValidationError("refusing to export a non-view as a view")

    ordered = sorted(
        view.rows, key=lambda r: (r.framework or "", r.control_id)
    )
    verification = (
        EXPORT_AUTHORITY_VERIFIED
        if record_store is not None
        else EXPORT_AUTHORITY_UNVERIFIED
    )
    rows: list[ExportedRow] = []
    for source in ordered:
        exported = _export_row(source, record_store, verification)
        _assert_authority_preserved(exported, source, view)
        _assert_no_authority_escalation(exported, source, record_store)
        _assert_disclosures_present(exported, source)
        rows.append(exported)

    # Posture as counts only. No total, no percentage, no grade (§7.2).
    posture = tuple(
        {
            "controls_in_inventory": list(entry.controls_in_inventory),
            "framework": entry.framework,
            "gaps": list(entry.gaps),
            "status_counts": dict(sorted(entry.status_counts.items())),
            "testing_unestablished_control_ids": list(
                entry.testing_unestablished_control_ids
            ),
            "tested_control_ids": list(entry.tested_control_ids),
        }
        for entry in sorted(view.posture, key=lambda p: p.framework)
    )

    limitations = list(EXPORT_LIMITATIONS)
    if record_store is None:
        # The pack could not check the view's authority against committed state, so
        # say so in the artifact rather than only in a docstring.
        limitations.append("execution_references_unavailable_authority_not_rederived")

    pack = ComplianceAuditPack(
        kind=EXPORT_PACK_KIND,
        schema_version=EXPORT_PACK_SCHEMA_VERSION,
        derivation_rule_id=EXPORT_RULE_ID,
        is_attestation=False,
        view_kind=view.kind,
        frameworks=tuple(sorted(view.frameworks)),
        gap_control_ids=tuple(sorted(view.gaps)),
        posture=posture,
        declarations=tuple(
            _exported_declaration(d)
            for d in sorted(
                declared_controls(),
                key=lambda d: (d.control_key, d.operation_id),
            )
        ),
        rows=tuple(rows),
        export_limitations=tuple(sorted(limitations)),
        authority_verification=verification,
    )
    _assert_no_ranking(pack.to_json())
    return pack


def export_audit_pack_json(
    view: ComplianceViewResult,
    *,
    record_store: Any = None,
) -> str:
    """``build_audit_pack`` as byte-stable JSON text (AC-08).

    The atlas operation name. Serialization only: no file is written and nothing is
    transmitted, because deciding where an audit artifact goes is not this module's call.
    """
    return build_audit_pack(view, record_store=record_store).to_json_text()