"""Tests for aegis.fabric.truth (02H slice).

Covers FX-047 (P3 CUSTOMER_TRUTH_PARITY): no loss or unjustified promotion of
customer-visible truth at Fabric ownership cutover, human review on any diff,
and a reversible flag-level cutover that never re-runs the current request.
"""

from __future__ import annotations

import pytest

from aegis.fabric.truth import (
    CutoverParityViolation,
    CustomerTruthFact,
    OwnershipCutover,
    SameRequestFailoverForbidden,
    UnjustifiedPromotion,
    cutover_parity_report,
    human_review_attestation_ref,
    require_cutover_parity,
)
from aegis.fabric.records import (
    KIND_HUMAN_REVIEW_ATTESTATION,
    MODE_AUTHORITATIVE_FABRIC,
    MODE_AUTHORITATIVE_LEGACY,
    MODE_DUAL_RUN_DIAGNOSTIC,
    ObservationRecord,
)
from aegis.fabric.resolve import CEILING_ON, OWNERSHIP_FABRIC, OWNERSHIP_LEGACY


def fact(*, ref: str, question: str = "TLS server fingerprint",
         verdict: str = "nginx/1.25", target: str = "tgt-1",
         mode: str = MODE_AUTHORITATIVE_LEGACY) -> CustomerTruthFact:
    return CustomerTruthFact(
        finding_ref=ref,
        security_question=question,
        verdict=verdict,
        target_ref=target,
        execution_mode=mode,
    )


def attestation_record(*, finding_ref: str):
    return ObservationRecord(
        observation_id=f"att-{finding_ref}",
        record_class="REVIEW_FACT",
        record_kind=KIND_HUMAN_REVIEW_ATTESTATION,
        observed_at_utc=None,
        execution_mode=MODE_AUTHORITATIVE_LEGACY,
        capability_id="CAP-1",
        operation_id="OP-FINGERPRINT-HTTP-PROBE",
        execution_ref="exec-1",
        execution_attempt_id="attempt-1",
        session_ref="session-1",
        provider_id="REVIEW-PROV",
        adapter_id="NOT_APPLICABLE",
        correlation_keys=(finding_ref,),
    )


class TestFX047CustomerTruthParity:
    """No loss or unjustified promotion at ownership cutover."""

    def test_identical_truth_passes(self) -> None:
        legacy = (fact(ref="F-1"), fact(ref="F-2"))
        fabric = (
            fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),
            fact(ref="F-2", mode=MODE_AUTHORITATIVE_FABRIC),
        )
        report = require_cutover_parity(legacy, fabric)
        assert report.passes() is True
        assert report.missing == ()
        assert report.unjustified_promotions == ()

    def test_loss_fails_closed(self) -> None:
        legacy = (fact(ref="F-1"), fact(ref="F-2"))
        fabric = (fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),)
        with pytest.raises(CutoverParityViolation):
            require_cutover_parity(legacy, fabric)

    def test_unjustified_promotion_fails_closed(self) -> None:
        legacy = (fact(ref="F-1"),)
        fabric = (
            fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),
            fact(ref="F-NEW", verdict="cve-2026-0001",
                 mode=MODE_AUTHORITATIVE_FABRIC),
        )
        with pytest.raises(UnjustifiedPromotion):
            require_cutover_parity(legacy, fabric)

    def test_human_review_justifies_promotion(self) -> None:
        legacy = (fact(ref="F-1"),)
        fabric = (
            fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),
            fact(ref="F-NEW", verdict="cve-2026-0001",
                 mode=MODE_AUTHORITATIVE_FABRIC),
        )
        report = require_cutover_parity(legacy, fabric, attested={"F-NEW"})
        assert len(report.justified_promotions) == 1
        assert report.unjustified_promotions == ()

    def test_report_counts_semantic_facts(self) -> None:
        legacy = (fact(ref="F-1"), fact(ref="F-2"))
        fabric = (
            fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),
            fact(ref="F-2", mode=MODE_AUTHORITATIVE_FABRIC),
        )
        report = cutover_parity_report(legacy, fabric)
        assert report.legacy_count == 2
        assert report.fabric_count == 2

    def test_attestation_ref_extraction(self) -> None:
        attestation = attestation_record(finding_ref="F-NEW")
        assert human_review_attestation_ref(attestation) == "F-NEW"


class TestOwnershipCutoverGate:
    """Cutover flips ownership for FUTURE executions; rollback is flag-only."""

    def test_cutover_gated_by_parity(self) -> None:
        gate = OwnershipCutover()
        legacy = (fact(ref="F-1"),)
        fabric = (fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),)
        new_ownership = gate.apply_cutover(
            "CAP-1", "OP-1", legacy, fabric,
        )
        assert new_ownership == OWNERSHIP_FABRIC
        assert gate.ownership("CAP-1", "OP-1") == OWNERSHIP_FABRIC

    def test_cutover_blocked_by_loss(self) -> None:
        gate = OwnershipCutover()
        legacy = (fact(ref="F-1"), fact(ref="F-2"))
        fabric = (fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),)
        with pytest.raises(CutoverParityViolation):
            gate.apply_cutover("CAP-1", "OP-1", legacy, fabric)
        assert gate.ownership("CAP-1", "OP-1") == OWNERSHIP_LEGACY

    def test_rollback_is_flag_only_no_rerun(self) -> None:
        gate = OwnershipCutover()
        legacy = (fact(ref="F-1"),)
        fabric = (fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),)
        gate.apply_cutover("CAP-1", "OP-1", legacy, fabric)
        assert gate.ownership("CAP-1", "OP-1") == OWNERSHIP_FABRIC
        rolled = gate.rollback("CAP-1", "OP-1")
        assert rolled == OWNERSHIP_LEGACY
        assert gate.ownership("CAP-1", "OP-1") == OWNERSHIP_LEGACY

    def test_next_request_mode_after_cutover(self) -> None:
        gate = OwnershipCutover()
        legacy = (fact(ref="F-1"),)
        fabric = (fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),)
        gate.apply_cutover("CAP-1", "OP-1", legacy, fabric)
        mode = gate.execution_mode_after_cutover("CAP-1", "OP-1", CEILING_ON)
        assert mode == MODE_AUTHORITATIVE_FABRIC

    def test_per_operation_ownership_isolated(self) -> None:
        gate = OwnershipCutover()
        legacy = (fact(ref="F-1"),)
        fabric = (fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),)
        gate.apply_cutover("CAP-1", "OP-1", legacy, fabric)
        assert gate.ownership("CAP-1", "OP-1") == OWNERSHIP_FABRIC
        assert gate.ownership("CAP-1", "OP-2") == OWNERSHIP_LEGACY

    def test_shadow_fact_never_truth_cutover(self) -> None:
        gate = OwnershipCutover()
        legacy = (fact(ref="F-1"),)
        shadow_promotion = (
            fact(ref="F-1", mode=MODE_AUTHORITATIVE_FABRIC),
            fact(ref="F-CMP", verdict="diagnostic",
                 mode=MODE_DUAL_RUN_DIAGNOSTIC),
        )
        with pytest.raises(UnjustifiedPromotion):
            gate.apply_cutover("CAP-1", "OP-1", legacy, shadow_promotion)