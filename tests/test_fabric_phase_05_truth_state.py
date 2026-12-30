"""Focused tests for CAP-TRUTH-STATE authority-envelope enforcement.

Phase 05 slice 1: maturity tiers (EXP/INT/VAL/CERT) stay separate from
evidence semantics (observed/derived/hypothesis). The DECLARED operation
envelope (REQ-CAP-004 / XDOM-002) and explicit producer/certification rules
restrict output claims — never maturity, and never by rewriting source records.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

import aegis.fabric.truth_state as truth_state

from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    KIND_NEGATIVE,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    ObservationRecord,
    derive_observation_id,
)
from aegis.fabric.truth_state import (
    AUTHORITY_ENVELOPES,
    BASIS_TRUTH_4_MODEL,
    BASIS_TRUTH_8_WEAKEST_SOURCE,
    BASIS_TRUTH_11_HUMAN_REVIEW,
    BASIS_REQ_CAP_004_ENVELOPE,
    OPERATION_ID,
    PROVIDER_KIND_HUMAN_REVIEW,
    PROVIDER_KIND_MODEL,
    CapabilityMaturity,
    CertConstraint,
    ClaimEvaluation,
    ReportContext,
    TruthStateResult,
    build_restriction_record,
    can_claim_certified,
    derived_projection_authority,
    evaluate_claim,
    evaluate_truth_state,
    mixed_source_projection,
    negative_record_truth,
    render_coverage_hole,
    report_claim_ceiling,
    supported_authority,
    validate_negative_meaning,
)

CAP = "CAP-TEST-WEB-XSS"
OP = "OP-WEB-XSS-REFLECTION"
PROV = "PROV-TEST"
ADP = "ADP-TEST"


def make_record(*, ceiling: str, kind: str = KIND_POSITIVE, key: str = "",
                session_ref: str = "s1", evidence_refs: tuple = ("ev-1",),
                execution_ref: str = "e1",
                semantic_payload: dict | None = None) -> ObservationRecord:
    return ObservationRecord(
        observation_id=derive_observation_id(
            session_ref=session_ref, execution_ref=execution_ref, execution_attempt_id="a1",
            record_class=CLASS_TARGET_OBSERVATION, record_kind=kind,
            producer_id=PROV, producer_version="1.0.0",
            local_record_key=f"rec:{ceiling}:{kind}:{key}",
        ),
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=kind,
        observed_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=CAP,
        operation_id=OP,
        execution_ref=execution_ref,
        execution_attempt_id="a1",
        session_ref=session_ref,
        provider_id=PROV,
        adapter_id=ADP,
        provider_version="1.0.0",
        adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("target-1",),
        evidence_refs=evidence_refs,
        truth_authority_ceiling=ceiling,
        semantic_payload=(
            semantic_payload if semantic_payload is not None else {}
        ),
    )


def maturity(m: str) -> CapabilityMaturity:
    return CapabilityMaturity(
        capability_id=CAP,
        maturity=m,
        lifecycle="ACTIVE",
        runtime_availability="AVAILABLE",
        deployment_activation="ENABLED",
    )


# ---------------------------------------------------------------------------
# 1. Maturity tiers stay separate from evidence semantics
# ---------------------------------------------------------------------------

def test_observed_claim_from_int_capability_is_not_hypothesis():
    """An INT capability's DIRECT observation keeps OBSERVED authority.

    REQ-CAP-004 declares the envelope per operation; INT maturity does not
    relabel captured evidence down to hypothesis.
    """
    rec = make_record(ceiling="observed")
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="observed",
        declared_envelope="observed",   # direct observation op (san-harvest)
    )
    assert eval_.claim_authority == "observed"
    assert eval_.restricted is False


def test_cert_maturity_never_promotes_a_hypothesis_claim():
    """Certification maturity alone never promotes hypothesis evidence."""
    rec = make_record(ceiling="hypothesis")
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="hypothesis",
        declared_envelope="observed",
    )
    assert eval_.claim_authority == "hypothesis"
    assert eval_.restricted is False


def test_maturity_has_no_authority_ceiling_mapping():
    """CapabilityMaturity exposes no envelope mapping (EXP/INT/VAL/CERT ≠ O/D/H)."""
    assert not hasattr(maturity("CERT"), "authority_ceiling")
    tiers = ["EXP", "INT", "VAL", "CERT"]
    for t in tiers:
        m = maturity(t)
        assert m.execution_possible() is True
        assert m.maturity == t


def test_authority_vocabulary_is_evidence_origin():
    assert AUTHORITY_ENVELOPES == ("observed", "derived", "hypothesis")
    assert supported_authority("observed")
    assert supported_authority("derived")
    assert not supported_authority("RECORD")
    assert not supported_authority("CERT")


# ---------------------------------------------------------------------------
# 2. Envelope cap (REQ-CAP-004) and producer-kind restrictions
# ---------------------------------------------------------------------------

def test_claim_never_renders_above_declared_envelope():
    rec = make_record(ceiling="observed")
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="observed",
        declared_envelope="derived",
    )
    assert eval_.claim_authority == "derived"
    assert eval_.restricted is True
    assert eval_.restriction_basis == BASIS_REQ_CAP_004_ENVELOPE


def test_derived_claim_within_envelope_is_not_restricted():
    rec = make_record(ceiling="derived")
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="derived",
        declared_envelope="derived",
    )
    assert eval_.claim_authority == "derived"
    assert eval_.restricted is False
    assert eval_.producer_restriction is False


def test_model_producer_always_hypothesis():
    rec = make_record(ceiling="observed")
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="observed",
        declared_envelope="observed",
        producer_kind=PROVIDER_KIND_MODEL,
    )
    assert eval_.claim_authority == "hypothesis"
    assert eval_.restricted is True
    assert eval_.restriction_basis == BASIS_TRUTH_4_MODEL
    assert eval_.producer_restriction is True


def test_human_review_never_observed():
    rec = make_record(ceiling="observed")
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="observed",
        declared_envelope="observed",
        producer_kind=PROVIDER_KIND_HUMAN_REVIEW,
    )
    assert eval_.claim_authority == "derived"
    assert eval_.restriction_basis == BASIS_TRUTH_11_HUMAN_REVIEW


# ---------------------------------------------------------------------------
# 3. Mixed-source derivations (TRUTH-8 / REQ-CAP-041)
# ---------------------------------------------------------------------------

def test_weakest_source_wins_for_derived_projection():
    assert derived_projection_authority(["observed", "observed", "hypothesis"]) == "hypothesis"
    assert derived_projection_authority(["observed", "derived"]) == "derived"
    assert derived_projection_authority(["observed", "observed"]) == "derived"


def test_mixed_source_projection_records_restriction():
    p = mixed_source_projection(
        record_id="proj-1",
        source_authorities=["observed", "hypothesis"],
        source_record_ids=["obs-1", "hyp-2"],
    )
    assert p.claim_authority == "hypothesis"
    assert p.restricted is True
    assert p.restriction_basis == BASIS_TRUTH_8_WEAKEST_SOURCE


def test_all_observed_sources_projection_is_derived_not_observed():
    p = mixed_source_projection(
        record_id="proj-2",
        source_authorities=["observed", "observed"],
        source_record_ids=["obs-1", "obs-2"],
    )
    assert p.claim_authority == "derived"
    assert p.restricted is True
    assert p.restriction_basis == BASIS_TRUTH_8_WEAKEST_SOURCE


# ---------------------------------------------------------------------------
# 4. CERTIFIED label (capability/operation certification — never a finding)
# ---------------------------------------------------------------------------

def test_certified_requires_valid_scoped_cert_binding_envelope():
    constraint = CertConstraint(
        capability_id=CAP, operation_id=OP,
        present=True, authority_envelope="derived",
    )
    assert can_claim_certified(constraint, "observed") is False   # above bound envelope
    assert can_claim_certified(constraint, "derived") is True
    assert can_claim_certified(constraint, "hypothesis") is True


def test_certified_never_without_valid_record():
    absent = CertConstraint(capability_id=CAP, operation_id=OP, present=False)
    assert can_claim_certified(absent, "observed") is False
    assert can_claim_certified(absent, "derived") is False


def test_certified_never_certifies_the_finding_itself():
    c = CertConstraint(
        capability_id=CAP, operation_id=OP, present=True, authority_envelope="derived",
    )
    # A hypothesis SOURCE finding is never CONFIRMED by certification: its
    # claim authority stays hypothesis. The CERTIFIED label (when allowed)
    # describes the scoped capability/operation certification, not the finding.
    rec = make_record(ceiling="hypothesis")
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="hypothesis",
        declared_envelope="observed",
    )
    assert eval_.claim_authority == "hypothesis"
    assert eval_.restricted is False
    # The CERTIFIED label may describe a certified capability whose bound
    # envelope covers this claim — but it never confirms the finding itself.
    assert can_claim_certified(c, eval_.claim_authority) is True
    assert can_claim_certified(c, "observed") is False  # above the bound envelope


def test_certified_envelope_ok_ignores_unknown_envelope():
    bad = CertConstraint(
        capability_id=CAP, operation_id=OP, present=True,
        authority_envelope="RECORD",  # fabric capture vocab, not O/D/H
    )
    assert bad.certified_envelope_ok("derived") is False


# ---------------------------------------------------------------------------
# 5. Report truth flow (REQ-CAP-043 / XDOM-018)
# ---------------------------------------------------------------------------

def test_report_claim_respects_envelope_and_holes():
    ctx = ReportContext()
    eval_ = evaluate_claim(
        record_id="r1", source_authority="observed", declared_envelope="derived",
    )
    assert report_claim_ceiling(eval_, ctx) == "derived"
    assert report_claim_ceiling(
        eval_, ReportContext(completion="FAILED")
    ) == "unassessed"
    assert report_claim_ceiling(
        eval_, ReportContext(coverage="MINIMAL")
    ) == "unassessed"


def test_coverage_hole_is_explicit():
    h = render_coverage_hole("CAP-TEST-WEB-XSS", "katarina unavailable")
    assert h["status"] == "coverage_hole"
    assert h["truth_authority"] == "unassessed"


# ---------------------------------------------------------------------------
# 6. Confirm-negative semantics (REQ-CAP-044 / §6)
# ---------------------------------------------------------------------------

def test_bounded_negative_valid_and_unbounded_invalid():
    assert validate_negative_meaning("EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS")
    assert validate_negative_meaning("PORT_NOT_OBSERVED_UNDER_TESTED_CONDITIONS")
    assert not validate_negative_meaning("SAFE")
    assert not validate_negative_meaning("NOT_VULNERABLE")
    assert not validate_negative_meaning("NOT_EXPLOITABLE")
    assert not validate_negative_meaning("NO_RISK")
    assert not validate_negative_meaning("FALSE_POSITIVE")
    assert not validate_negative_meaning(None)


def test_negative_record_truth_is_bounded():
    rec = make_record(
        kind=KIND_NEGATIVE,
        ceiling="derived",
        semantic_payload={
            "negative_meaning": "EXPLOITABILITY_NOT_DEMONSTRATED_UNDER_TESTED_CONDITIONS",
        },
    )
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="derived",
        declared_envelope="derived",
    )
    out = negative_record_truth(rec, eval_, ReportContext())
    assert out["truth_claim"] == "exploitability_not_demonstrated"
    assert out["surface_authority"] == "derived"


def test_negative_record_without_meaning_is_invalid():
    rec = make_record(kind=KIND_NEGATIVE, ceiling="derived", semantic_payload={})
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="derived",
        declared_envelope="derived",
    )
    out = negative_record_truth(rec, eval_, ReportContext())
    assert out["truth_claim"] == "invalid_negative"


# ---------------------------------------------------------------------------
# 7. Engine entry point + immutable source + provenance decision records
# ---------------------------------------------------------------------------

def test_evaluate_keeps_source_registers_restrictions():
    """INT discovery observation stays observed; an over-envelope claim gets a
    provenance decision record; the SOURCE record is never rewritten."""
    over = make_record(ceiling="observed", key="over")   # but op envelope derived
    over = ObservationRecord(**{
        **dict(over.__dict__), "operation_id": "OP-RISK-RANK",
    })
    direct = make_record(ceiling="observed", key="direct")  # direct observation op

    records = [direct, over]
    result = evaluate_truth_state(
        records,
        {CAP: maturity("INT")},
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
    )
    assert isinstance(result, TruthStateResult)
    assert len(result.evaluations) == 2

    by_id = {e.record_id: e for e in result.evaluations}
    assert by_id[direct.observation_id].claim_authority == "observed"
    assert by_id[over.observation_id].claim_authority == "derived"
    assert by_id[over.observation_id].restricted is True
    assert by_id[over.observation_id].restriction_basis == BASIS_REQ_CAP_004_ENVELOPE

    # decision record built only for the restricted claim
    assert len(result.restriction_records) == 1
    dr = result.restriction_records[0]
    assert dr.derivation_rule_id == "EXV-TRUTH-CLAIM-1.0"
    assert dr.input_refs == (over.observation_id,)
    assert dr.semantic_payload["claim_authority"] == "derived"
    assert dr.truth_authority_ceiling == "derived"

    # source records untouched: ceilings unchanged, no decision payload embedded
    assert direct.truth_authority_ceiling == "observed"
    assert over.truth_authority_ceiling == "observed"
    assert "TRUTH_CLAIM" not in direct.semantic_payload
    assert "TRUTH_CLAIM" not in over.semantic_payload


def test_observed_source_keeps_provenance_when_capability_uncertified():
    """An OBSERVED record retains its source provenance and ceiling even when
    the capability has no CERT record — it is not demoted."""
    rec = make_record(ceiling="observed")
    result = evaluate_truth_state(
        [rec],
        {CAP: maturity("EXP")},  # EXP maturity, uncertified
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        declared_envelopes={"OP-WEB-XSS-REFLECTION": "observed"},
    )
    assert result.report_claims[rec.observation_id] == "observed"
    assert rec.truth_authority_ceiling == "observed"
    assert rec.evidence_refs == ("ev-1",)  # source provenance retained unchanged


def test_derived_result_keeps_derivation_provenance_when_capability_certified():
    """A DERIVED record keeps derivation provenance even when the capability
    holds a CERT record — certification does not rewrite provenance."""
    rec = make_record(ceiling="derived")
    cert = CertConstraint(
        capability_id=CAP, operation_id=OP, present=True, authority_envelope="derived",
    )
    result = evaluate_truth_state(
        [rec],
        {CAP: maturity("CERT")},
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        cert_constraints={OP: cert},
        declared_envelopes={OP: "observed"},
    )
    e = result.evaluations[0]
    assert e.claim_authority == "derived"
    assert e.restricted is False
    assert rec.derivation_rule_id is None  # callers attach their own rule; never stripped


def test_evaluate_nonexecutable_capability_is_coverage_hole():
    m = CapabilityMaturity(
        capability_id=CAP, maturity="CERT", lifecycle="ACTIVE",
        runtime_availability="UNAVAILABLE", deployment_activation="ENABLED",
    )
    result = evaluate_truth_state(
        [make_record(ceiling="observed")],
        {CAP: m},
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
    )
    assert len(result.coverage_holes) == 1
    assert result.coverage_holes[0]["truth_authority"] == "unassessed"
    assert len(result.report_claims) == 1
    assert list(result.report_claims.values()) == ["unassessed"]


def test_restriction_record_id_is_deterministic():
    e = evaluate_claim(
        record_id="rec-000000000000001",
        source_authority="observed",
        declared_envelope="derived",
    )
    a = build_restriction_record(
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        capability_id=CAP, operation_id=OP, provider_id=PROV, adapter_id=ADP,
        provider_version="1.0.0", adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("target-1",), evidence_refs=("ev-1",),
        subject_record_id="rec-000000000000001", evaluation=e,
    )
    b = build_restriction_record(
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        capability_id=CAP, operation_id=OP, provider_id=PROV, adapter_id=ADP,
        provider_version="1.0.0", adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("target-1",), evidence_refs=("ev-1",),
        subject_record_id="rec-000000000000001", evaluation=e,
    )
    assert a.observation_id == b.observation_id
    assert a.input_refs == ("rec-000000000000001",)


# ---------------------------------------------------------------------------
# 8. Application-path wiring (capability_app conduit registration)
# ---------------------------------------------------------------------------

def test_operation_registered_in_engine_keys():
    import aegis.fabric.capability_app as app
    assert truth_state.OPERATION_ID in app.ENGINE_KEYS
    assert truth_state.OPERATION_ID in app._CAPABILITY_BY_OP
    assert truth_state.OPERATION_ID in app._PROVIDER_BY_OP
    assert app.ENGINE_KEYS[truth_state.OPERATION_ID] == "truth_state"


def test_run_capability_truth_state_through_app_path(tmp_path, monkeypatch):
    """Fresh-process-style wire: conduit runs OP-TRUTH-STATE and persists only
    restriction decision records, never rewriting sources."""
    import aegis.fabric.capability_app as app

    from aegis.fabric.records import RecordStore

    # Force the conduit's durable store onto a temp path and a fixed session
    # so the conduit and the test load the same records.
    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:ts-test", "exec:ts-test", "at:ts-test", 1,))

    store_path = app._session_store_path("session:ts-test")
    store = RecordStore(session_ref="session:ts-test", store_path=store_path)
    store.put(make_record(ceiling="observed", key="direct", session_ref="session:ts-test"))
    over = make_record(ceiling="observed", key="over", session_ref="session:ts-test")
    over = ObservationRecord(**{**dict(over.__dict__), "operation_id": "OP-RISK-RANK"})
    store.put(over)  # derived-envelope op: claim restricted to derived

    result = app.run_capability(
        truth_state.OPERATION_ID,
        "target-1",
    )

    assert result.terminal_state == "COMPLETED"
    assert result.operation_id == "OP-TRUTH-STATE"
    assert result.provider_id == "PROV-EXV-TRUTHSTATE"
    assert result.record_count == 1  # only the restriction decision record

    # Source records are untouched; the decision record is a NEW durable record.
    reloaded = RecordStore(session_ref="session:ts-test", store_path=store_path)
    recs = reloaded.records()
    assert len(recs) == 3
    sources = [r for r in recs if r.derivation_rule_id != "EXV-TRUTH-CLAIM-1.0"]
    decision = [r for r in recs if r.derivation_rule_id == "EXV-TRUTH-CLAIM-1.0"]
    assert len(sources) == 2
    assert len(decision) == 1
    assert decision[0].input_refs == (over.observation_id,)
    assert all(s.truth_authority_ceiling == "observed" for s in sources)


# ---------------------------------------------------------------------------
# 9. Report truth flow (TRUTH-10) + decision records distinguishable downstream
# ---------------------------------------------------------------------------

def test_truth_claim_records_distinguishable_from_findings():
    """Truth-decision records read as decision records, NEVER as findings.

    Deterministic from ``derivation_rule_id`` (EXV-TRUTH-CLAIM-1.0) at read
    time: they are excluded from security-finding rendering and from rankable
    source input, so downstream consumers always tell them apart.
    """
    from aegis.fabric.records import (
        is_truth_claim_derived,
        render_as_security_finding,
        source_finding,
    )

    source = make_record(ceiling="observed")
    eval_ = evaluate_claim(
        record_id=source.observation_id,
        source_authority="observed",
        declared_envelope="derived",   # derived-envelope op restriction
    )
    decision = build_restriction_record(
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        capability_id=CAP, operation_id=OP, provider_id=PROV, adapter_id=ADP,
        provider_version="1.0.0", adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("target-1",), evidence_refs=("ev-1",),
        subject_record_id=source.observation_id, evaluation=eval_,
    )
    assert is_truth_claim_derived(decision)
    assert not render_as_security_finding(decision)
    assert not source_finding(decision)
    assert decision.derivation_rule_id == "EXV-TRUTH-CLAIM-1.0"


def test_correlation_excludes_truth_claim_records():
    """A truth-decision record is never re-correlatable input (excluded)."""
    from aegis.fabric.correlation import correlate_findings
    from aegis.fabric.records import is_truth_claim_derived, source_finding

    source = make_record(
        ceiling="observed", key="src",
        semantic_payload={"host": "target-1", "parameter": "q"},
    )
    eval_ = evaluate_claim(
        record_id=source.observation_id,
        source_authority="observed",
        declared_envelope="derived",
    )
    decision = build_restriction_record(
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        capability_id=CAP, operation_id=OP, provider_id=PROV, adapter_id=ADP,
        provider_version="1.0.0", adapter_version="1.0.0",
        normalizer_schema_version="1.0.0",
        target_refs=("target-1",), evidence_refs=("ev-1",),
        subject_record_id=source.observation_id, evaluation=eval_,
    )
    assert is_truth_claim_derived(decision)
    assert source_finding(source)

    outcome = correlate_findings(
        findings=(source, decision),
        session_ref="s1",
        execution_ref="e1",
        execution_attempt_id="a1",
        record_store=None,
    )
    assert outcome.excluded.get("truth_claim_derived") == 1
    assert source.observation_id in outcome.standalone_refs


def test_report_truth_claim_grounded_labels_with_assurance_metadata():
    """Grounded answers carry the OBSERVED/DERIVED/HYPOTHESIS scripted label.

    The capability's assurance tier rides along as metadata and never promotes
    the claim (REQ-CAP-043 assurance consumption).
    """
    from aegis.fabric.truth_state import (
        SCRIPTED_LABEL_OBSERVED,
        report_truth_claim,
    )

    rec = make_record(ceiling="observed")
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="observed",
        declared_envelope="observed",
    )
    decision = report_truth_claim(
        rec, eval_, ReportContext(), maturity=maturity("INT"),
    )
    assert decision.grounded is True
    assert decision.scripted_label == "OBSERVED"
    assert decision.surface_authority == "observed"
    assert decision.source_assurance == "INT"      # carried
    assert decision.hypothesis_label is None


def test_report_truth_claim_ungrounded_hypothesis_marker():
    """An un-grounded answer is NEVER upgraded: explicit H- marker, capped lab.

    TRUTH-10: a claim without durable evidence refs surfaces as HYPOTHESIS
    with an explicit ``H-NO-GROUNDING`` marker — no fabricated grounding.
    """
    from aegis.fabric.truth_state import (
        HYPOTHESIS_NO_GROUNDING,
        SCRIPTED_LABEL_HYPOTHESIS,
        report_truth_claim,
    )

    rec = make_record(ceiling="observed", evidence_refs=())
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="observed",
        declared_envelope="observed",
    )
    assert eval_.claim_authority == "observed"  # capture ceiling preserved
    decision = report_truth_claim(rec, eval_, ReportContext())
    assert decision.grounded is False
    assert decision.scripted_label == SCRIPTED_LABEL_HYPOTHESIS
    assert decision.hypothesis_label == HYPOTHESIS_NO_GROUNDING
    assert decision.surface_authority == "hypothesis"
    assert decision.claim_authority == "hypothesis"  # capped, never observed


def test_report_truth_claim_coverage_hole_renders_unassessed():
    """Incomplete/poor-coverage surfaces render as UNASSESSED, never silence."""
    from aegis.fabric.truth_state import (
        SCRIPTED_LABEL_UNASSESSED,
        report_truth_claim,
    )

    rec = make_record(ceiling="observed")
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="observed",
        declared_envelope="observed",
    )
    decision = report_truth_claim(
        rec, eval_, ReportContext(completion="PARTIAL"),
    )
    assert decision.scripted_label == SCRIPTED_LABEL_UNASSESSED
    assert decision.surface_authority == "unassessed"
    assert decision.grounded is False


def test_report_truth_claim_lower_tier_never_raises_source_authority():
    """Assurance metadata never raises another source's truth authority.

    A DERIVED claim authored by an INT capability stays DERIVED; a CERT
    capability's maturity never lifts a source above its envelope either.
    """
    from aegis.fabric.truth_state import (
        SCRIPTED_LABEL_DERIVED,
        report_truth_claim,
    )

    rec = make_record(ceiling="derived")
    eval_ = evaluate_claim(
        record_id=rec.observation_id,
        source_authority="derived",
        declared_envelope="derived",
    )
    decision = report_truth_claim(
        rec, eval_, ReportContext(), maturity=maturity("INT"),
    )
    assert decision.scripted_label == SCRIPTED_LABEL_DERIVED
    assert decision.surface_authority == "derived"
    assert decision.claim_authority == "derived"       # not raised by INT/CERT

    # CERT capability maturity must not lift an OBSERVED claim either —
    # the envelope, not the tier, governs.
    rec2 = make_record(ceiling="derived", key="d2")
    eval2 = evaluate_claim(
        record_id=rec2.observation_id,
        source_authority="derived",
        declared_envelope="derived",
    )
    decision2 = report_truth_claim(
        rec2, eval2, ReportContext(), maturity=maturity("CERT"),
    )
    assert decision2.surface_authority == "derived"
    assert decision2.source_assurance == "CERT"
    assert decision2.scripted_label == SCRIPTED_LABEL_DERIVED


def test_report_truth_claim_certified_label_requires_bound_envelope():
    """CERTIFIED label needs a scoped CERT record; the label never relabels.

    A hypothesis claim under a certified derived envelope may carry CERTIFIED
    while its scripted label stays HYPOTHESIS (label != authority bump).
    """
    from aegis.fabric.truth_state import (
        SCRIPTED_LABEL_HYPOTHESIS,
        report_truth_claim,
    )

    cert = CertConstraint(
        capability_id=CAP, operation_id=OP,
        present=True, authority_envelope="derived",
    )
    hyp = make_record(ceiling="hypothesis", key="h")
    eval_h = evaluate_claim(
        record_id=hyp.observation_id,
        source_authority="hypothesis",
        declared_envelope="derived",
    )
    decision = report_truth_claim(hyp, eval_h, ReportContext(), cert=cert)
    assert decision.certified is True
    assert decision.scripted_label == SCRIPTED_LABEL_HYPOTHESIS  # never relabeled
    assert decision.claim_authority == "hypothesis"

    # A claim above the bound envelope can never be labeled CERTIFIED.
    obs = make_record(ceiling="observed", key="o")
    eval_o = evaluate_claim(
        record_id=obs.observation_id,
        source_authority="observed",
        declared_envelope="derived",   # capped to derived by the envelope
    )
    decision_o = report_truth_claim(obs, eval_o, ReportContext(), cert=cert)
    assert decision_o.claim_authority == "derived"
    assert decision_o.certified is True  # derived claim within derived envelope
    assert decision_o.scripted_label == "DERIVED"


def test_evaluate_truth_state_assured_report_decisions():
    """assurance_reporting resolves ReportTruthDecision per observation."""
    rec = make_record(ceiling="observed")
    result = evaluate_truth_state(
        [rec],
        {CAP: maturity("INT")},
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        declared_envelopes={"OP-WEB-XSS-REFLECTION": "observed"},
        assurance_reporting=True,
    )
    assert rec.observation_id in result.report_decisions
    d = result.report_decisions[rec.observation_id]
    assert d.scripted_label == "OBSERVED"
    assert d.source_assurance == "INT"


def test_evaluate_truth_state_coverage_gated_record_renders_unassessed():
    """Execution-gated records render UNASSESSED decisions (never silence)."""
    rec = make_record(ceiling="observed", key="gated")
    mat = CapabilityMaturity(
        capability_id=CAP, maturity="VAL", lifecycle="ACTIVE",
        runtime_availability="DEGRADED", deployment_activation="ENABLED",
    )
    result = evaluate_truth_state(
        [rec],
        {CAP: mat},
        session_ref="s1", execution_ref="e1", execution_attempt_id="a1",
        declared_envelopes={"OP-WEB-XSS-REFLECTION": "observed"},
        assurance_reporting=True,
    )
    assert result.coverage_holes
    d = result.report_decisions[rec.observation_id]
    assert d.scripted_label == "UNASSESSED"
    assert d.surface_authority == "unassessed"


def test_truth_decision_records_excluded_from_downstream_app_correlation(tmp_path, monkeypatch):
    """App path: after OP-TRUTH-STATE, a later correlation pass excludes the
    truth-decision record at read time (distinguishable throughout processing)."""
    import aegis.fabric.capability_app as app
    import aegis.fabric.correlation as correlation

    from aegis.fabric.records import RecordStore, is_truth_claim_derived, source_finding

    def fake_store_path(session_ref: str):
        return tmp_path / "fabric" / f"{session_ref.replace(':', '_')}.json"

    monkeypatch.setattr(app, "_session_store_path", fake_store_path)
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:ts-down", "exec:ts-down", "at:ts-down", 1,))

    store_path = app._session_store_path("session:ts-down")
    store = RecordStore(session_ref="session:ts-down", store_path=store_path)
    store.put(make_record(
        ceiling="observed", key="src", session_ref="session:ts-down",
        semantic_payload={"host": "target-1", "parameter": "q"},
    ))
    over = make_record(
        ceiling="observed", key="over", session_ref="session:ts-down",
        semantic_payload={"host": "target-1", "parameter": "q"},
    )
    over = ObservationRecord(**{**dict(over.__dict__), "operation_id": "OP-RISK-RANK"})
    store.put(over)  # derived-envelope op: claim restricted to derived

    result = app.run_capability(truth_state.OPERATION_ID, "target-1")
    assert result.record_count == 1  # only the restriction decision record

    reloaded = RecordStore(session_ref="session:ts-down", store_path=store_path)
    decision = [r for r in reloaded.records() if r.derivation_rule_id == "EXV-TRUTH-CLAIM-1.0"]
    assert len(decision) == 1
    assert is_truth_claim_derived(decision[0])
    assert not source_finding(decision[0])      # read-time distinguishable

    # The app-path source loader only ever hands findings to correlation;
    # the decision record never becomes re-correlatable input.
    loader_records = app._load_session_source_records("session:ts-down")
    assert len(loader_records) == 2
    assert all(source_finding(r) for r in loader_records)

    corr = app.run_capability(correlation.OPERATION_ID, "target-1")
    assert corr.terminal_state == "COMPLETED"
    assert corr.record_count >= 1  # source correlation still proceeded