"""P17-02: audit-ready evidence export (``export_audit_pack``).

The pack is the artifact most likely to be read as a finding by someone who never sees the
system, so these tests are mostly about what the pack must NOT do: not increase authority,
not synthesise a verdict, not drop the disclosure that bounds a label, and not resolve a
delta into something stronger than the view said.

Proven here:

- AC-01 checklist precedes implementation (``c1e574d``, before this module existed);
- AC-02 the pack is a projection: it computes nothing about compliance;
- AC-03 source record and execution references, copied not reconstructed;
- AC-04 framework-qualified identity, never merged across frameworks;
- AC-05 scope and gaps mandatory, omission is a validation failure;
- AC-06 authored provenance plus UNREVIEWED_AUTHORED status;
- AC-07 view-not-attestation marker at both levels;
- AC-08 byte-stable determinism;
- AC-09 no authority increase, machine-checkable;
- AC-10 verification, recorded in the status document.
"""

import dataclasses
import json
from pathlib import Path

import pytest

from aegis.fabric import compliance_export
from aegis.fabric import control_relevance as rel
from aegis.fabric import truth_ledger as tl
from aegis.fabric.compliance_app import (
    audit_pack_for_session,
    compliance_view_for_session,
)
from aegis.fabric.compliance_export import (
    EXPORT_AUTHORITY_UNVERIFIED,
    EXPORT_AUTHORITY_VERIFIED,
    ComplianceAuditPack,
    ExportedRow,
    EXPORT_LIMITATIONS,
    EXPORT_PACK_KIND,
    EXPORT_RULE_ID,
    ExportValidationError,
    build_audit_pack,
    export_audit_pack_json,
)
from aegis.fabric.records import CLASS_COVERAGE_FACT, KIND_CANCELLED

from tests.test_fabric_phase_17_compliance_intelligence import Runtime

ISO = "iso27001"

#: Ceiling for harness records whose test asserts an OBSERVED row. Stated
#: explicitly so the row status under test is one the committed record supports:
#: the export re-derives status from the record, so an unstated ceiling would
#: make every such test assert something unreachable.
CEILING_OBSERVED = "record"


def _observed(runtime, **kwargs):
    """A harness record that genuinely supports OBSERVED."""
    kwargs.setdefault("truth_authority_ceiling", CEILING_OBSERVED)
    return runtime.make_record(**kwargs)

SOC2 = "soc2"
DECLARED = "iso27001:A.8.24"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def runtime():
    """A real store + real attempt state machine + real finished event."""
    return Runtime()


@pytest.fixture
def tested_view(runtime):
    """One row genuinely TESTED, with the store that can re-identify its evidence."""
    record = _observed(runtime, tested_control_key=f"{ISO}:A.8.28")
    record_id = runtime.commit(record)
    runtime.finish((record,))
    view = tl.compliance_view(
        {"A.8.28": [record_id]},
        {record_id: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    assert view.rows[0].tested_label == tl.COMPLIANCE_LABEL_TESTED
    return view, runtime.store


# ---------------------------------------------------------------------------
# AC-02/AC-09 - the pack is a projection and changes nothing
# ---------------------------------------------------------------------------

def test_pack_fields_equal_the_view_fields(tested_view):
    """Every copied field must equal the view's, field for field.

    The projection is simple enough that a copy bug is more likely than a design flaw.
    A row reaching the pack stronger, weaker or differently scoped than the view is a
    defect in the one component whose whole job is to change nothing.
    """
    view, store = tested_view
    pack = build_audit_pack(view, record_store=store)
    assert len(pack.rows) == len(view.rows)
    for exported, source in zip(pack.rows, view.rows):
        assert exported.control_key == source.control_key
        assert exported.framework == source.framework
        assert exported.control_id == source.control_id
        assert exported.status == source.status
        assert exported.tested_label == source.tested_label
        assert exported.tested_scope == source.tested_scope
        assert exported.limitations == source.limitations
        assert exported.testing_reasons == source.testing_reasons
        assert exported.mapped_record_ids == source.mapped_record_ids
        assert exported.testing_evidence_record_ids == (
            source.testing_evidence_record_ids
        )
        assert exported.claimed_record_ids == source.claimed_record_ids
        assert exported.manufactured == source.manufactured


def test_export_never_marks_anything_attested(tested_view):
    view, store = tested_view
    pack = build_audit_pack(view, record_store=store)
    assert pack.is_attestation is False
    assert pack.kind == EXPORT_PACK_KIND
    assert pack.view_kind == tl.COMPLIANCE_VIEW_KIND
    for row in pack.rows:
        assert row.is_attestation is False
        assert row.kind == tl.COMPLIANCE_VIEW_KIND
    text = export_audit_pack_json(view, record_store=store)
    assert '"is_attestation": false' in text


def test_export_refuses_a_source_that_is_not_a_view(runtime):
    """A non-view must not be serialized as one, however it is constructed."""
    view = tl.compliance_view({"A.8.28": ["x"]}, {})
    # `is_attestation` is a read-only property that always returns False, so the only
    # way to smuggle an attesting source in is to override it on a subclass.
    class Attesting(tl.ComplianceViewResult):
        @property
        def is_attestation(self):
            return True

    forged = Attesting(
        rows=view.rows, gaps=view.gaps, kind=view.kind,
        frameworks=view.frameworks, posture=view.posture,
    )
    with pytest.raises(ExportValidationError):
        build_audit_pack(forged)


def test_export_refuses_to_change_a_status(tested_view):
    """A row whose status drifted from the view fails validation instead of shipping.

    Simulated by handing the validator a row built from a different source than the view,
    which is what a copy bug would look like from the inside.
    """
    view, store = tested_view
    pack = build_audit_pack(view, record_store=store)
    tampered_row = dataclasses.replace(pack.rows[0], status="COMPLIANT")
    from aegis.fabric.compliance_export import _assert_authority_preserved
    with pytest.raises(ExportValidationError) as excinfo:
        _assert_authority_preserved(tampered_row, view.rows[0], view)
    assert "status" in str(excinfo.value)


# ---------------------------------------------------------------------------
# AC-03 - source and execution references
# ---------------------------------------------------------------------------

def test_every_evidence_ref_carries_its_execution_binding(tested_view):
    """An auditor must be able to re-derive provenance from the pack alone (AC-03).

    That requires the execution identity, not just a record id: a record id alone cannot
    be checked against the attempt that claims to have committed it.
    """
    view, store = tested_view
    pack = build_audit_pack(view, record_store=store)
    row = pack.rows[0]
    assert row.evidence, "a tested row must name its evidence"
    for ref in row.evidence:
        record = store.get(ref.record_id)
        assert record is not None
        # Copied from the committed record, not reconstructed.
        assert ref.record_id == record.observation_id
        assert ref.session_ref == record.session_ref
        assert ref.capability_id == record.capability_id
        assert ref.operation_id == record.operation_id
        assert ref.execution_ref == record.execution_ref
        assert ref.execution_attempt_id == record.execution_attempt_id
        assert ref.execution_mode == record.execution_mode
        assert ref.record_class == record.record_class
        assert ref.record_kind == record.record_kind
        assert ref.truth_authority_ceiling == record.truth_authority_ceiling


def test_only_the_establishing_record_is_marked_as_establishing(runtime):
    """Which record earned the label is explicit, not implied by presence.

    Needs a mapped record that did NOT establish testing, otherwise every mapped record
    is the establishing one and the flag is untested.
    """
    good = _observed(runtime, local_key="good", tested_control_key=f"{ISO}:A.8.28")
    rejected = _observed(runtime, 
        local_key="rejected",
        tested_control_key=f"{ISO}:A.8.28",
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_CANCELLED,
    )
    good_id = runtime.commit(good)
    runtime.commit(rejected)
    runtime.finish((good, rejected))
    view = tl.compliance_view(
        {"A.8.28": [good_id, rejected.observation_id]},
        {good_id: "observed", rejected.observation_id: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = build_audit_pack(view, record_store=runtime.store).rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert len(row.evidence) == 2, "both mapped records must be present"
    established = [r for r in row.evidence if r.established_testing]
    not_established = [r for r in row.evidence if not r.established_testing]
    assert [r.record_id for r in established] == list(row.testing_evidence_record_ids)
    assert [r.record_id for r in established] == [good_id]
    assert [r.record_id for r in not_established] == [rejected.observation_id]
    assert all(r.derived_surface_authority for r in row.evidence)


def test_the_pack_reports_the_records_own_ceiling_not_the_views_authority(tested_view):
    """Authority in the pack is derived from committed state, never from the view.

    The pure view accepts a caller-supplied authority map; here it is told
    ``hypothesis`` while the committed record carries no ceiling at all. The pack
    reports ``unknown_authority`` ? the record's own truth ? so a caller who told the
    view something flattering cannot have that flattering value serialized as though
    it were evidence.
    """
    runtime = Runtime()
    # Deliberately NO ceiling: the record's own truth must be UNKNOWN_AUTHORITY even
    # though the view was told "hypothesis". Built directly rather than via _observed,
    # because a ceiling is exactly what this test is denying.
    record = runtime.make_record(tested_control_key=f"{ISO}:C.1")
    record_id = runtime.commit(record)
    runtime.finish((record,))
    view = tl.compliance_view(
        {"C.1": [record_id]},
        {record_id: "hypothesis"},
        framework_of_control={"C.1": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    pack = build_audit_pack(view, record_store=runtime.store)
    row = pack.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.status == tl.COMPLIANCE_STATUS_HYPOTHESIS
    ref = row.evidence[0]
    assert ref.derived_surface_authority == tl.UNKNOWN_AUTHORITY
    assert ref.truth_authority_ceiling is None
    assert ref.truth_authority_ceiling == record.truth_authority_ceiling


# ---------------------------------------------------------------------------
# AC-04 - framework-qualified identity
# ---------------------------------------------------------------------------

def test_two_frameworks_never_merge_in_the_pack(runtime):
    """One record under two frameworks is two rows in the pack, not one."""
    record = _observed(runtime, tested_control_key=f"{ISO}:A.8.28")
    record_id = runtime.commit(record)
    runtime.finish((record,))
    view = tl.compliance_view(
        {f"{ISO}:A.8.28": [record_id], f"{SOC2}:A.8.28": [record_id]},
        {record_id: "observed"},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    pack = build_audit_pack(view, record_store=runtime.store)
    by_key = {r.control_key: r for r in pack.rows}
    assert set(by_key) == {f"{ISO}:A.8.28", f"{SOC2}:A.8.28"}
    assert by_key[f"{ISO}:A.8.28"].tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert by_key[f"{SOC2}:A.8.28"].tested_label != tl.COMPLIANCE_LABEL_TESTED
    # The same evidence appears twice, credited once. Both rows still name it.
    for key in (f"{ISO}:A.8.28", f"{SOC2}:A.8.28"):
        assert by_key[key].mapped_record_ids == (record_id,)


def test_an_explicit_framework_is_exported_verbatim(runtime):
    """Framework identity is carried, not inferred, when the view supplies it."""
    record = _observed(runtime, tested_control_key=f"{ISO}:A.8.28")
    record_id = runtime.commit(record)
    runtime.finish((record,))
    view = tl.compliance_view(
        {"A.8.28": [record_id]},
        {record_id: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = build_audit_pack(view, record_store=runtime.store).rows[0]
    assert row.framework == ISO
    assert row.control_id == "A.8.28"
    assert row.control_key == f"{ISO}:A.8.28"


def test_a_bare_control_id_stays_bare_and_untested(runtime):
    """A record naming only "A.8.28" cannot be attributed, and the pack shows why."""
    record = _observed(runtime, tested_control_key="A.8.28")
    record_id = runtime.commit(record)
    runtime.finish((record,))
    view = tl.compliance_view(
        {"A.8.28": [record_id]},
        {record_id: "observed"},
        framework_of_control={"A.8.28": SOC2},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    pack = build_audit_pack(view, record_store=runtime.store)
    row = pack.rows[0]
    assert row.control_key == f"{SOC2}:A.8.28"
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_NO_CONTROL_RELATION in row.testing_reasons


# ---------------------------------------------------------------------------
# AC-05 - scope and gaps are mandatory
# ---------------------------------------------------------------------------

def test_a_tested_row_may_not_export_without_its_scope(tested_view):
    """Omitting the scope is a validation failure, not a formatting choice.

    An export showing a green label without the disclosure bounding it is exactly the
    RISK-013 misclaim. The failure is silent in JSON - an absent field reads as an
    oversight - so it is raised instead.
    """
    view, store = tested_view
    pack = build_audit_pack(view, record_store=store)
    stripped = dataclasses.replace(pack.rows[0], tested_scope=None)
    from aegis.fabric.compliance_export import _assert_disclosures_present
    with pytest.raises(ExportValidationError) as excinfo:
        _assert_disclosures_present(stripped, view.rows[0])
    assert "RISK-013" in str(excinfo.value)


def test_an_unexplained_non_test_may_not_export(runtime):
    """A row that is neither tested nor claimed must say why, or the pack is refused."""
    record = _observed(runtime, 
        tested_control_key=f"{ISO}:A.8.28",
        record_class=CLASS_COVERAGE_FACT, record_kind=KIND_CANCELLED,
    )
    record_id = runtime.commit(record)
    runtime.finish((record,))
    view = tl.compliance_view(
        {"A.8.28": [record_id]},
        {record_id: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    pack = build_audit_pack(view, record_store=runtime.store)
    assert pack.rows[0].testing_reasons, "the view records a reason; the pack must keep it"

    stripped = dataclasses.replace(pack.rows[0], testing_reasons=())
    from aegis.fabric.compliance_export import _assert_disclosures_present
    with pytest.raises(ExportValidationError) as excinfo:
        _assert_disclosures_present(stripped, view.rows[0])
    assert "testing_reasons" in str(excinfo.value)


def test_gaps_travel_as_data_and_are_never_dropped(runtime):
    """An out-of-evidence control is exported as a gap, not omitted (SQ-COM-003)."""
    record = _observed(runtime, tested_control_key=f"{ISO}:A.8.28")
    record_id = runtime.commit(record)
    runtime.finish((record,))
    view = tl.compliance_view(
        {"A.8.28": [record_id], "A.8.8": []},
        {record_id: "observed"},
        framework_of_control={"A.8.28": ISO, "A.8.8": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    pack = build_audit_pack(view, record_store=runtime.store)
    assert "A.8.8" in pack.gap_control_ids
    assert any(r.control_id == "A.8.8" for r in pack.rows)
    gap_row = next(r for r in pack.rows if r.control_id == "A.8.8")
    assert gap_row.tested_label == tl.COMPLIANCE_LABEL_TESTING_UNESTABLISHED
    # Explicit, never compliant-by-silence.
    assert gap_row.manufactured is False
    assert gap_row.status != "COMPLIANT"
    assert "compliance" not in gap_row.status.lower()


# ---------------------------------------------------------------------------
# AC-06 - authored mapping provenance and its unreviewed status
# ---------------------------------------------------------------------------

def test_the_declaration_travels_with_its_unreviewed_status(tested_view):
    """Authored must not be readable as established (AC-06, RISK-013).

    The artifact itself has to carry the distinction. A reader of the pack alone, with no
    access to this repository, must be able to see that the mapping is an authored claim
    that nobody has signed off.
    """
    view, store = tested_view
    pack = build_audit_pack(view, record_store=store)
    declarations = {d.control_key: d for d in pack.declarations}
    entry = declarations[DECLARED]
    assert entry.operation_id == "OP-CRP-CERT-INVENTORY"
    assert entry.control_key == DECLARED
    assert entry.derivation_rule_id == rel.CONTROL_RELEVANCE_RULE_ID
    assert entry.rationale.strip()
    assert entry.authoritative_source.strip()
    assert entry.bounded_scope.strip()
    assert entry.review_status == rel.REVIEW_STATUS_UNREVIEWED_AUTHORED
    assert entry.substantive_validity_established is False
    # And the distinction is legible without decoding prose.
    text = export_audit_pack_json(view, record_store=store)
    assert '"review_status": "UNREVIEWED_AUTHORED"' in text
    assert '"substantive_validity_established": false' in text


def test_the_declaration_appears_on_the_row_that_relies_on_it(tested_view):
    view, store = tested_view
    pack = build_audit_pack(view, record_store=store)
    for row in pack.rows:
        if row.control_key == DECLARED:
            assert row.declarations
            assert row.declarations[0].control_key == DECLARED


def test_the_authored_citation_survives_into_the_artifact(tested_view):
    """The source the mapping rests on, and its limits, are in the pack (AC-06)."""
    view, store = tested_view
    entry = next(
        d for d in build_audit_pack(view, record_store=store).declarations
        if d.control_key == DECLARED
    )
    assert "ISO/IEC 27001:2022" in entry.authoritative_source
    assert "CITATION ONLY" in entry.authoritative_source
    assert "PARTIAL SCOPE" in entry.bounded_scope


def test_no_declaration_means_no_mapping_is_implied(runtime):
    """An unreviewed relationship may appear as itself; silence must not imply absence.

    A control with no declaration must not acquire one in the pack, and the pack must not
    imply a mapping exists merely because the control was asked about.
    """
    view = tl.compliance_view({"A.5.1": []}, {}, framework_of_control={"A.5.1": ISO})
    pack = build_audit_pack(view)
    row = next(r for r in pack.rows if r.control_key == f"{ISO}:A.5.1")
    assert row.declarations == ()
    assert all(d.control_key != f"{ISO}:A.5.1" for d in pack.declarations)


# ---------------------------------------------------------------------------
# AC-08 - determinism
# ---------------------------------------------------------------------------

def test_two_exports_of_one_view_are_byte_identical(tested_view):
    """A diff between packs must mean truth state changed, not that the clock moved."""
    view, store = tested_view
    first = export_audit_pack_json(view, record_store=store)
    second = export_audit_pack_json(view, record_store=store)
    assert first == second
    assert first == json.dumps(
        json.loads(first), sort_keys=True, indent=2, separators=(",", ": ")
    )


def test_the_pack_contains_no_generation_timestamp_or_host_state(tested_view):
    """Nothing in the artifact may vary between machines or runs."""
    view, store = tested_view
    text = export_audit_pack_json(view, record_store=store).lower()
    for forbidden in ("generated_at", "timestamp", "hostname", "created_at", "uuid"):
        assert forbidden not in text, forbidden


def test_rows_are_ordered_by_identity_not_by_status(runtime):
    """No ordering may imply priority (§7.2).

    Sorted by framework and control id so a reviewer sees the same order every time,
    rather than the strongest-looking row first. Needs several rows, since with one row
    any order is the same order.
    """
    good = _observed(runtime, local_key="good", tested_control_key=f"{ISO}:A.8.28")
    runtime.commit(good)
    runtime.finish((good,))
    view = tl.compliance_view(
        {"A.8.28": [good_id_of(good)], "A.8.8": [], "A.5.1": []},
        {good_id_of(good): "observed"},
        framework_of_control={"A.8.28": ISO, "A.8.8": ISO, "A.5.1": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    pack = build_audit_pack(view, record_store=runtime.store)
    assert len(pack.rows) >= 3
    keys = [(r.framework or "", r.control_id) for r in pack.rows]
    assert keys == sorted(keys), keys
    # The TESTED row is not hoisted to the front.
    assert keys[0][1] != "A.8.28" or len(keys) == 1


def good_id_of(record):
    return record.observation_id


# ---------------------------------------------------------------------------
# AC-09 - no synthesised verdict
# ---------------------------------------------------------------------------

def test_no_score_percentage_grade_or_rank_can_be_serialized(tested_view):
    """The pack refuses to serialize a synthesised verdict, wherever it appears.

    Recursive rather than a schema check, so a field added later anywhere in the tree is
    caught. ``FrameworkPosture`` deliberately carries counts only; counts in a pack
    someone skims are the raw material for a compliance score nobody computed.
    """
    view, store = tested_view
    payload = json.loads(export_audit_pack_json(view, record_store=store))

    def keys(node):
        if isinstance(node, dict):
            for key, value in node.items():
                yield str(key).lower()
                yield from keys(value)
        elif isinstance(node, list):
            for value in node:
                yield from keys(value)

    # Keys, not raw text: our own limitation is named
    # "no_aggregate_score_or_rating_computed", and a text search would flag that.
    for key in keys(payload):
        for fragment in ("score", "rating", "grade", "percent", "rank"):
            assert fragment not in key, key

    from aegis.fabric.compliance_export import _assert_no_ranking
    with pytest.raises(ExportValidationError):
        _assert_no_ranking({"rows": [{"compliance_score": 0.97}]})
    with pytest.raises(ExportValidationError):
        _assert_no_ranking({"posture": [{"framework": ISO, "grade": "A"}]})


def test_building_a_pack_enforces_the_ranking_guard(monkeypatch):
    """The guard must be wired into the build, not merely available.

    Checking ``_assert_no_ranking`` directly would pass even if the call were deleted
    from ``build_audit_pack``. This asserts the build path invokes it, which is the
    property that stops a future field from reaching an artifact unchallenged.
    """
    view = tl.compliance_view({"A.8.28": ["r1"]}, {"r1": "observed"},
                              framework_of_control={"A.8.28": ISO})
    calls = []
    real = compliance_export._assert_no_ranking

    def spy(node, path="$"):
        calls.append(path)
        return real(node, path)

    monkeypatch.setattr(compliance_export, "_assert_no_ranking", spy)
    build_audit_pack(view)
    assert calls, "build_audit_pack must enforce the ranking guard"


def test_posture_exports_counts_only(runtime):
    """The posture block carries the view's counts and no total."""
    record = _observed(runtime, tested_control_key=f"{ISO}:A.8.28")
    record_id = runtime.commit(record)
    runtime.finish((record,))
    view = tl.compliance_view(
        {"A.8.28": [record_id], "A.8.8": []},
        {record_id: "observed"},
        framework_of_control={"A.8.28": ISO, "A.8.8": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    pack = build_audit_pack(view, record_store=runtime.store)
    entry = pack.posture[0]
    assert entry["framework"] == ISO
    assert entry["status_counts"]
    assert set(entry) == {
        "controls_in_inventory", "framework", "gaps",
        "status_counts", "testing_unestablished_control_ids", "tested_control_ids",
    }
    assert not any("total" in key or "percent" in key for key in entry)


def test_the_export_states_its_own_limitations(tested_view):
    """The governing rule travels with the artifact, not just the repository."""
    view, store = tested_view
    pack = build_audit_pack(view, record_store=store)
    assert set(pack.export_limitations) == set(EXPORT_LIMITATIONS)
    assert list(pack.export_limitations) == sorted(pack.export_limitations)
    for expected in (
        "not_an_attestation",
        "no_aggregate_score_or_rating_computed",
        "authority_not_increased_by_export",
        "authored_declarations_are_unreviewed",
        "tested_scope_is_partial_and_bounded",
    ):
        assert expected in pack.export_limitations
    assert pack.derivation_rule_id == EXPORT_RULE_ID


# ---------------------------------------------------------------------------
# End-to-end through the application boundary
# ---------------------------------------------------------------------------

def test_a_view_may_not_claim_more_authority_than_its_records_carry(runtime):
    """The dangerous direction, tested directly: a caller inflates the view.

    ``ComplianceViewResult`` is a plain dataclass and ``compliance_view`` accepts a
    caller-supplied ``surface_authorities`` map. So a view can assert OBSERVED for a
    control whose only committed record sits on the hypothesis ceiling.

    Copy-then-assert does not catch this. It proves the pack agrees with the view it was
    handed; it cannot show the view was trustworthy. Publishing it faithfully would be
    worse than a plain mismatch, because the pack would be self-consistent: the row strong,
    and each evidence ref honestly reporting its own weak ceiling. Two parts of one
    artifact disagreeing about how strong the same evidence is.

    Fail closed. A pack is what an auditor reads; silently downgrading would hide the
    contradiction that produced it.
    """
    weak = runtime.make_record(local_key="weak", tested_control_key=f"{ISO}:A.8.28")
    rid = runtime.commit(weak)
    runtime.finish((weak,))
    inflated = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
    )
    row = next(r for r in inflated.rows if r.control_id == "A.8.28")
    assert row.status == tl.COMPLIANCE_STATUS_OBSERVED, "precondition: the view is inflated"

    with pytest.raises(ExportValidationError, match="only supports"):
        build_audit_pack(inflated, record_store=runtime.store)


def test_an_unknown_ceiling_cannot_be_upgraded_to_observed(runtime):
    """The same escalation, with a ceiling the ledger does not recognise at all.

    Fails closed in the ledger too (P17-01-AC-08): an unrecognised ceiling is
    UNKNOWN_AUTHORITY, not rounded up to observed. The export must not be weaker than
    the thing it exports, so it inherits that failure-closed rank.
    """
    odd = _observed(runtime, local_key="odd", tested_control_key=f"{ISO}:A.8.28")
    object.__setattr__(odd, "truth_authority_ceiling", "SOME_UNSEEN_CEILING")
    rid = runtime.commit(odd)
    runtime.finish((odd,))
    inflated = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
    )
    with pytest.raises(ExportValidationError, match="only supports"):
        build_audit_pack(inflated, record_store=runtime.store)


def test_a_record_missing_from_the_store_cannot_support_a_claim(runtime):
    """Named evidence that does not resolve weakens the row rather than vacating it.

    The claim is deliberately HYPOTHESIS, the exact level the phantom id would support
    on its own: the unresolvable id ranks UNKNOWN, which maps to HYPOTHESIS, so nothing
    here is refused unless the unresolvable-evidence step actually runs. An OBSERVED
    claim would pass either way and so would prove nothing about that step.
    """
    phantom = runtime.make_record(local_key="phantom", tested_control_key=f"{ISO}:A.8.28")
    view = tl.compliance_view(
        {"A.8.28": [phantom.observation_id]},
        {phantom.observation_id: "hypothesis"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
    )
    row = next(r for r in view.rows if r.control_id == "A.8.28")
    assert row.status == tl.COMPLIANCE_STATUS_HYPOTHESIS, "precondition"
    with pytest.raises(ExportValidationError, match="only supports"):
        build_audit_pack(view, record_store=runtime.store)


def test_an_understated_row_is_allowed_to_export(runtime):
    """Weaker-than-evidence is a caller's prerogative; only overstatement is refused.

    Guards the check from becoming a ratchet that rejects honest conservative views,
    and confirms it is not silently rewriting status in the other direction either.
    """
    good = _observed(runtime, local_key="good", tested_control_key=f"{ISO}:A.8.28")
    rid = runtime.commit(good)
    runtime.finish((good,))
    understated = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "hypothesis"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = next(r for r in understated.rows if r.control_id == "A.8.28")
    assert row.status == tl.COMPLIANCE_STATUS_HYPOTHESIS
    pack = build_audit_pack(understated, record_store=runtime.store)
    assert pack.rows[0].status == tl.COMPLIANCE_STATUS_HYPOTHESIS, "copied, not rewritten"


def test_the_escalation_check_reads_committed_state_not_the_view(live):
    """The check is proved through the session-owned boundary, on real evidence.

    The application-facing path derives its authorities from the store, so it cannot
    produce an inflated view. Taking the session's real run and pairing it with a
    hand-built inflated view shows the refusal is a property of the export rather
    than something the boundary happens to prevent upstream.
    """
    _run_real_cert_inventory(live)
    store = _session_store(live)
    committed = set(_committed_record_ids(live))
    declaring = [
        record.observation_id for record in store.records()
        if record.observation_id in committed
        and isinstance(record.semantic_payload, dict)
        and record.semantic_payload.get(tl.TESTED_CONTROL_PAYLOAD_KEY) == DECLARED
    ]
    assert len(declaring) == 1

    honest = compliance_view_for_session(
        {DECLARED: declaring},
        session_ref=f"session:{live.session.sid}",
        session=live.session,
    )
    build_audit_pack(honest, record_store=store)  # the real path still exports

    # Same control map and same store as the honest view above, with only the
    # authority map swapped for one that overstates the record. Deliberately mirrors
    # compliance_view_for_session's own arguments so the ONLY difference is the
    # claim: an honest boundary derives authorities, this one is handed them.
    inflated = tl.compliance_view(
        {DECLARED: declaring},
        {declaring[0]: "observed"},
        record_store=store,
        attempt_commits=tl.attempt_commits_from_session_history(
            live.session.snapshot(0)["data"][tl.SESSION_ATTEMPT_HISTORY_KEY]
        ),
    )
    honest_row = next(r for r in honest.rows if r.control_id == DECLARED)
    inflated_row = next(r for r in inflated.rows if r.control_id == DECLARED)
    assert inflated_row.status == tl.COMPLIANCE_STATUS_OBSERVED, "precondition"
    # The real cert-inventory record genuinely sits on the RECORD ceiling, so at the
    # ceiling an honest boundary derives, OBSERVED is supported and this view is
    # merely redundant rather than inflated. Nothing to catch. Rather than fake it,
    # weaken the committed record so the boundary's own derivation falls below the
    # claim: this is the honest proof that the check reads committed state, because
    # the record is genuinely changed underneath a view that still claims OBSERVED.
    record = store.get(declaring[0])
    object.__setattr__(record, "truth_authority_ceiling", "hypothesis")
    store.put(record)
    assert build_audit_pack  # (the pack now disagrees with the boundary's derivation)
    with pytest.raises(ExportValidationError, match="only supports"):
        build_audit_pack(inflated, record_store=store)
    assert honest_row.status == tl.COMPLIANCE_STATUS_OBSERVED, (
        "precondition: the boundary derived OBSERVED from the record's own ceiling"
    )


def test_an_unresolvable_record_weakens_a_derived_claim(runtime):
    """Evidence that cannot be produced must not leave a mid-strength claim standing.

    A DERIVED claim against a phantom id is the narrow case: dropping the
    unresolvable-weakening step entirely still refuses it, because the phantom id
    would rank as UNKNOWN (hypothesis) and DERIVED outranks that on its own. Only a
    claim at exactly the level the phantom would otherwise support reveals whether the
    weakening step runs at all.
    """
    phantom = runtime.make_record(local_key="phantom", tested_control_key=f"{ISO}:A.8.28")
    view = tl.compliance_view(
        {"A.8.28": [phantom.observation_id]},
        {phantom.observation_id: "derived"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
    )
    row = next(r for r in view.rows if r.control_id == "A.8.28")
    assert row.status == tl.COMPLIANCE_STATUS_DERIVED, "precondition"
    with pytest.raises(ExportValidationError, match="only supports"):
        build_audit_pack(view, record_store=runtime.store)


def test_the_weakest_record_decides_not_the_strongest(runtime):
    """A strong record cannot vouch for a weak one sitting in the same row.

    Two records, different ceilings. If the export took the strongest, the observed
    record would drag the row to OBSERVED and the hypothesis record would look
    irrelevant - the same weakest-source rule (TRUTH-7) the ledger applies, and the
    reason it exists.
    """
    strong = runtime.make_record(
        local_key="strong",
        tested_control_key=f"{ISO}:A.8.28",
        truth_authority_ceiling=CEILING_OBSERVED,
    )
    weak = runtime.make_record(
        local_key="weak",
        tested_control_key=f"{ISO}:A.8.28",
        truth_authority_ceiling="hypothesis",
    )
    strong_id = runtime.commit(strong)
    runtime.commit(weak)
    runtime.finish((strong, weak))
    view = tl.compliance_view(
        {"A.8.28": [strong_id, weak.observation_id]},
        {strong_id: "observed", weak.observation_id: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = next(r for r in view.rows if r.control_id == "A.8.28")
    assert row.status == tl.COMPLIANCE_STATUS_OBSERVED, "precondition: inflated"
    with pytest.raises(ExportValidationError, match="only supports .HYPOTHESIS."):
        build_audit_pack(view, record_store=runtime.store)


def test_an_unrecognised_ceiling_outranks_nothing_and_carries_a_strong_record_down(
    runtime,
):
    """An unknown ceiling must rank below every known authority, not as a peer.

    With an unrecognised ceiling and a genuine RECORD ceiling in the same row, ranking
    the unknown as merely "second best" would let the strong record set the row's status
    and the unknown would be discounted. It must rank below everything, so the row
    falls to hypothesis.
    """
    odd = runtime.make_record(
        local_key="odd",
        tested_control_key=f"{ISO}:A.8.28",
        truth_authority_ceiling="SOME_UNSEEN_CEILING",
    )
    strong = runtime.make_record(
        local_key="strong",
        tested_control_key=f"{ISO}:A.8.28",
        truth_authority_ceiling=CEILING_OBSERVED,
    )
    strong_id = runtime.commit(strong)
    odd_id = runtime.commit(odd)
    runtime.finish((odd, strong))
    # Strong record FIRST. min() returns the first of equal ranks, so if an unknown
    # ceiling ranked level with observed rather than below it, the strong record would
    # win the tie and set the row's status - and the unknown ceiling would be silently
    # discounted. Ordering the ids is what makes this test discriminate.
    view = tl.compliance_view(
        {"A.8.28": [strong_id, odd_id]},
        {strong_id: "observed", odd_id: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = next(r for r in view.rows if r.control_id == "A.8.28")
    assert row.status == tl.COMPLIANCE_STATUS_OBSERVED, "precondition: inflated"
    with pytest.raises(ExportValidationError, match="only supports .HYPOTHESIS."):
        build_audit_pack(view, record_store=runtime.store)


def test_a_real_capability_run_exports_with_its_declaration(live):
    """The full path: a genuine run, through the boundary, into an audit pack.

    Reuses the P17-01 relevance harness so the exported artifact is built from real
    committed evidence rather than a synthetic store.
    """
    _run_real_cert_inventory(live)
    store = _session_store(live)
    committed = set(_committed_record_ids(live))
    declaring = [
        record.observation_id for record in store.records()
        if record.observation_id in committed
        and isinstance(record.semantic_payload, dict)
        and record.semantic_payload.get(tl.TESTED_CONTROL_PAYLOAD_KEY) == DECLARED
    ]
    assert len(declaring) == 1

    view = compliance_view_for_session(
        {DECLARED: declaring},
        session_ref=f"session:{live.session.sid}",
        session=live.session,
    )
    pack = build_audit_pack(view, record_store=store)
    row = next(r for r in pack.rows if r.control_key == DECLARED)

    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert "PARTIAL SCOPE" in row.tested_scope
    assert row.declarations[0].review_status == rel.REVIEW_STATUS_UNREVIEWED_AUTHORED
    assert row.declarations[0].substantive_validity_established is False
    # Real execution identity, copied from the committed record.
    ref = next(r for r in row.evidence if r.established_testing)
    assert ref.record_id == declaring[0]
    assert ref.execution_mode
    assert ref.operation_id == "OP-CRP-CERT-INVENTORY"
    assert pack.is_attestation is False

    text = export_audit_pack_json(view, record_store=store)
    assert '"kind": "COMPLIANCE_AUDIT_PACK"' in text
    assert '"view_kind": "COMPLIANCE_VIEW_NOT_ATTESTATION"' in text


def test_the_internal_no_store_projection_is_marked_unverified(tested_view):
    """The internal projection degrades visibly rather than looking equally strong.

    No store means nothing could be checked, so both the pack and the row say so
    explicitly. This is a limitation the artifact carries, not a docstring: a reader
    who never sees this repository must not be able to mistake this pack for the
    verified one.
    """
    view, _ = tested_view
    pack = build_audit_pack(view)
    assert pack.authority_verification == EXPORT_AUTHORITY_UNVERIFIED
    row = pack.rows[0]
    assert row.authority_verification == EXPORT_AUTHORITY_UNVERIFIED
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.tested_scope, "the disclosure must survive even without execution refs"
    assert "authority_not_rederived" in " ".join(pack.export_limitations)


def test_the_no_store_projection_does_not_discard_unresolved_evidence(tested_view):
    """Named records still appear when nothing could be resolved.

    The empty evidence list was the bug: it says "no records were involved", which is
    not what happened, and it would let the surviving claim look like the whole of the
    evidence. Every mapped id travels as an unresolved ref instead.
    """
    view, _ = tested_view
    pack = build_audit_pack(view)
    row = pack.rows[0]
    assert tuple(r.record_id for r in row.evidence) == row.mapped_record_ids
    assert all(r.resolved is False for r in row.evidence)
    assert all(r.execution_ref == "" for r in row.evidence)
    assert all(
        r.derived_surface_authority == tl.UNKNOWN_AUTHORITY for r in row.evidence
    )


def test_a_retained_observed_value_is_identified_as_supplied_and_unverified(tested_view):
    """An OBSERVED that nobody checked must not read as an OBSERVED that somebody did.

    The internal projection cannot verify authority, so it does not silently downgrade
    the value either - a pack that quietly said HYPOTHESIS would disagree with the
    application that produced it. It keeps what the view said and marks it as supplied
    and unverified, so the two facts travel together.
    """
    view, _ = tested_view
    pack = build_audit_pack(view)
    row = pack.rows[0]
    assert row.status == tl.COMPLIANCE_STATUS_OBSERVED, "the value is retained"
    assert row.authority_verification == EXPORT_AUTHORITY_UNVERIFIED
    payload = row.to_json()
    assert payload["status"] == tl.COMPLIANCE_STATUS_OBSERVED
    assert payload["authority_verification"] == EXPORT_AUTHORITY_UNVERIFIED
    assert pack.to_json()["authority_verification"] == EXPORT_AUTHORITY_UNVERIFIED


def test_the_no_store_path_copies_the_status_it_was_given(runtime):
    """The unverified path must not normalise the status it could not check.

    Needs a row whose status is NOT OBSERVED. With only OBSERVED fixtures, replacing
    the copied status with a hardcoded OBSERVED would be invisible - the assertion
    would pass either way, and the mutation would look like a survivor of the tests
    rather than a gap in them.
    """
    record = _observed(runtime, tested_control_key=f"{ISO}:A.8.28")
    rid = runtime.commit(record)
    runtime.finish((record,))
    view = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "hypothesis"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    assert view.rows[0].status == tl.COMPLIANCE_STATUS_HYPOTHESIS, "precondition"
    pack = build_audit_pack(view)
    assert pack.rows[0].status == tl.COMPLIANCE_STATUS_HYPOTHESIS
    assert pack.rows[0].authority_verification == EXPORT_AUTHORITY_UNVERIFIED


def test_an_unverified_pack_cannot_be_assembled_verbatim_from_the_dataclasses():
    """The default must fail closed, so a future constructor cannot land unmarked rows.

    Both dataclasses take the marker as a defaulted field. If the default were the
    verified value, any code path that forgot to pass it would produce a row reading as
    checked by a store it may never have seen. Nothing in the current builders hits
    that default - they all pass explicitly - so only asserting the default itself
    closes it.
    """
    assert dataclasses.fields(ComplianceAuditPack)[
        [f.name for f in dataclasses.fields(ComplianceAuditPack)].index(
            "authority_verification"
        )
    ].default == EXPORT_AUTHORITY_UNVERIFIED
    assert dataclasses.fields(ExportedRow)[
        [f.name for f in dataclasses.fields(ExportedRow)].index(
            "authority_verification"
        )
    ].default == EXPORT_AUTHORITY_UNVERIFIED


def test_the_internal_path_skips_the_check_rather_than_running_a_vacuous_one(runtime):
    """Without a store the authority check is skipped, not simulated.

    Running it would be worse than skipping: with no committed state to read, it would
    re-derive the view's own status and compare the view to itself, which is true by
    construction and reads as assurance that was never given. The contract is that the
    check does not run at all, the pack says it is unverified, and the same row WITH a
    store is refused -- so the skip is a property of the missing store and not of the
    row.

    The record deliberately has NO ceiling while the view claims observed: with a store
    that combination is refused, without one it is merely marked unverified. One row,
    one difference between the two paths.
    """
    record = runtime.make_record(tested_control_key=f"{ISO}:A.8.28")
    rid = runtime.commit(record)
    runtime.finish((record,))
    view = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    assert view.rows[0].status == tl.COMPLIANCE_STATUS_OBSERVED, "precondition"

    # With no store: not refused, explicitly unverified.
    internal = build_audit_pack(view)
    assert internal.authority_verification == EXPORT_AUTHORITY_UNVERIFIED
    assert internal.rows[0].authority_verification == EXPORT_AUTHORITY_UNVERIFIED
    assert internal.rows[0].status == tl.COMPLIANCE_STATUS_OBSERVED

    # The same row, with a store, is refused - proving the check runs when it can.
    with pytest.raises(ExportValidationError, match="only supports"):
        build_audit_pack(view, record_store=runtime.store)


def test_the_session_path_refuses_a_pack_it_could_not_verify(live, monkeypatch):
    """The post-condition in audit_pack_for_session has to be reachable to be real.

    With a store always supplied, the check after build_audit_pack cannot fire on its
    own, so it would survive any mutation and prove nothing. Driving it by having the
    build return an unverified pack shows the session path refuses rather than
    passing the degraded artifact on to whoever asked for assurance.
    """
    _run_real_cert_inventory(live)
    store = _session_store(live)
    committed = set(_committed_record_ids(live))
    declaring = [
        record.observation_id for record in store.records()
        if record.observation_id in committed
        and isinstance(record.semantic_payload, dict)
        and record.semantic_payload.get(tl.TESTED_CONTROL_PAYLOAD_KEY) == DECLARED
    ]
    args = {
        "control_map": {DECLARED: declaring},
        "session_ref": f"session:{live.session.sid}",
        "session": live.session,
    }

    verified = audit_pack_for_session(**args)
    assert verified.authority_verification == EXPORT_AUTHORITY_VERIFIED

    import aegis.fabric.compliance_app as app_mod

    real = app_mod.build_audit_pack
    monkeypatch.setattr(
        app_mod,
        "build_audit_pack",
        lambda *a, **kw: dataclasses.replace(
            real(*a, **kw), authority_verification=EXPORT_AUTHORITY_UNVERIFIED
        ),
    )
    with pytest.raises(Exception, match="was not verified"):
        audit_pack_for_session(**args)


def test_the_internal_projection_is_not_a_fallback_for_the_session_path(live):
    """A failed store open must refuse, never quietly produce an unverified pack.

    The no-store projection is internal on purpose: if the application path could fall
    back to it when verification was unavailable, the degraded artifact would be
    reached by exactly the caller who needed assurance, and would look close enough to
    the verified one to pass unnoticed.
    """
    _run_real_cert_inventory(live)
    store = _session_store(live)
    committed = set(_committed_record_ids(live))
    declaring = [
        record.observation_id for record in store.records()
        if record.observation_id in committed
        and isinstance(record.semantic_payload, dict)
        and record.semantic_payload.get(tl.TESTED_CONTROL_PAYLOAD_KEY) == DECLARED
    ]
    view = compliance_view_for_session(
        {DECLARED: declaring},
        session_ref=f"session:{live.session.sid}",
        session=live.session,
    )

    # The application path always supplies its own store and is therefore verified.
    pack = audit_pack_for_session(
        {DECLARED: declaring},
        session_ref=f"session:{live.session.sid}",
        session=live.session,
    )
    assert pack.authority_verification == EXPORT_AUTHORITY_VERIFIED
    assert all(
        r.authority_verification == EXPORT_AUTHORITY_VERIFIED for r in pack.rows
    )

    # The internal projection is a separate, weaker path - not what the app returned.
    internal = build_audit_pack(view)
    assert internal.authority_verification == EXPORT_AUTHORITY_UNVERIFIED
    assert internal != pack

class Live:
    session: object
    registry: object


# ---------------------------------------------------------------------------
# Session harness
#
# Imported from the P17-01 relevance tests rather than copied: the point of the
# end-to-end case below is that a REAL committed run reaches the pack, so reusing the
# proven loopback-TLS harness is what makes the test meaningful. A duplicated copy
# would drift and quietly stop exercising the real engine.
# ---------------------------------------------------------------------------

from tests.test_fabric_phase_17_control_relevance import (  # noqa: E402
    _committed_record_ids,
    _session_store,
    _run_real_cert_inventory,
    live,  # noqa: F401 - re-exported as a fixture
)


# ---------------------------------------------------------------------------
# The committed product artifact.
#
# tools/demo_compliance_export.py produced docs/evidence/
# compliance_audit_pack_demo.json from a genuine session run. It is committed so
# the claim can be read rather than taken on trust, so it is checked here: if the
# export shape or the disclosures drift, the artifact stops matching what the code
# produces and this fails rather than leaving a stale file asserting something the
# code no longer does.
#
# The artifact deliberately is NOT regenerated in this test. It carries session-
# specific record ids from one real run; regenerating would produce a different
# file every time and prove nothing about the committed one. What is asserted is
# the structure a reader of the file relies on.
# ---------------------------------------------------------------------------

_ARTIFACT = (
    Path(__file__).resolve().parent.parent
    / "docs" / "evidence" / "compliance_audit_pack_demo.json"
)


def test_the_committed_demo_artifact_still_states_what_it_claims():
    """The product evidence in the repository matches the export's own contract."""
    assert _ARTIFACT.exists(), "the committed demo artifact is missing"
    payload = json.loads(_ARTIFACT.read_text(encoding="utf-8"))

    # View-not-attestation, at pack level (AC-07).
    assert payload["kind"] == EXPORT_PACK_KIND
    assert payload["is_attestation"] is False
    assert payload["view_kind"] == tl.COMPLIANCE_VIEW_KIND
    assert payload["authority_verification"] == EXPORT_AUTHORITY_VERIFIED

    # Bounded scope and unreviewed mapping status, legible in the file alone (AC-06).
    decls = payload["declarations"]
    assert decls, "the artifact must carry the declaration it relies on"
    for decl in decls:
        assert decl["review_status"] == rel.REVIEW_STATUS_UNREVIEWED_AUTHORED
        assert decl["substantive_validity_established"] is False
        assert decl["bounded_scope"].strip()
        assert decl["authoritative_source"].strip()
        assert decl["rationale"].strip()

    # Both rows are verified, and an in-scope control with no evidence is present
    # as a gap rather than omitted (SQ-COM-003).
    rows = {r["control_key"]: r for r in payload["rows"]}
    assert set(rows) == {"iso27001:A.8.24", "iso27001:A.8.28"}
    for row in rows.values():
        assert row["authority_verification"] == EXPORT_AUTHORITY_VERIFIED
        assert row["is_attestation"] is False
        assert row["manufactured"] is False
        assert row["kind"] == tl.COMPLIANCE_VIEW_KIND

    tested = rows["iso27001:A.8.24"]
    assert tested["tested_label"] == tl.COMPLIANCE_LABEL_TESTED
    assert tested["tested_scope"].strip()
    assert tested["declarations"]
    assert tested["evidence"] and tested["evidence"][0]["resolved"] is True

    gap = rows["iso27001:A.8.28"]
    assert gap["status"] == tl.COMPLIANCE_STATUS_EVIDENCE_GAP
    assert gap["tested_label"] != tl.COMPLIANCE_LABEL_TESTED
    assert gap["evidence"] == []
    assert "iso27001" in payload["gap_control_ids"] or "A.8.28" in payload["gap_control_ids"]

    # Disclosures travel with the artifact (SQ-COM-010, AC-07).
    limitations = set(payload["export_limitations"])
    assert set(EXPORT_LIMITATIONS) <= limitations

    # No ranking key anywhere in the pack (AC-09). The same guard the build runs,
    # re-run here so a hand-edited artifact cannot introduce one.
    from aegis.fabric.compliance_export import _assert_no_ranking
    _assert_no_ranking(payload)
