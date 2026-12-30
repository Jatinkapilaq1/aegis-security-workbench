"""Tests for aegis.fabric.records (02E slice).

Covers: FX-018 (record taxonomy, UNTESTED gate), FX-022 (evidence boundary),
FX-023 (DT projection isolation), FX-024 (no cross-session contamination),
FX-027 (negative_meaning discipline), FX-031 (REVIEW_FACT not automated),
FX-037 (ID collision domain + integrity guard), FX-038 (redaction round-trip),
FX-040 (durable survives restart), FX-043 (truth quarantine),
FX-051 (cause-specific UNAVAILABLE mapping).
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from aegis.fabric.records import (
    COMPARISON_MODES,
    COVERAGE_OBLIGATION_EXPLICITLY_REQUESTED,
    COVERAGE_OBLIGATION_ASSESSMENT_PLAN,
    FORBIDDEN_NEGATIVE_MEANINGS,
    MODE_AUTHORITATIVE_FABRIC,
    MODE_AUTHORITATIVE_LEGACY,
    MODE_DUAL_RUN_DIAGNOSTIC,
    MODE_SHADOW_IMPORT,
    MODE_SHADOW_PLAN,
    RANKING_DERIVATION_IDS,
    RANKING_DERIVATION_RULE_ID,
    TRUTH_ELIGIBLE_MODES,
    UNAVAILABLE_CAUSE_LEGACY_SOURCE_UNAVAILABLE,
    UNAVAILABLE_CAUSE_PROVIDER_READINESS,
    WRITE_STATUS_IDEMPOTENT_NOOP,
    WRITE_STATUS_WRITTEN,
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    CLASS_REVIEW_FACT,
    CLASS_TARGET_OBSERVATION,
    CrossSessionError,
    DuplicateEvidenceRef,
    EnvelopeViolation,
    EvidenceBoundaryViolation,
    EvidenceStore,
    IntegrityConflictError,
    KIND_COULD_NOT_TEST,
    KIND_DENIED,
    KIND_HUMAN_REVIEW_REQUIRED,
    KIND_INCONCLUSIVE,
    KIND_NEGATIVE,
    KIND_POSITIVE,
    KIND_PROVIDER_UNAVAILABLE,
    KIND_UNTESTED,
    NegativeMeaningViolation,
    ObservationRecord,
    RECORD_COMMITMENT_DURABLE,
    RECORD_COMMITMENT_EPHEMERAL,
    RecordStore,
    TruthQuarantineViolation,
    UnknownCoverageObligation,
    UnknownUnavailableCause,
    assert_truth_eligible,
    canonical_payload_digest,
    derive_observation_id,
    finding_eligible,
    may_commit_untested,
    record_to_finding_dict,
    render_as_automated_evidence,
    render_as_security_finding,
    require_negative_meaning,
    require_untested_obligation,
    source_finding,
    truth_quarantine_allows,
    unavailable_coverage_fact,
    validate_negative_meaning,
    validate_record_envelope,
)
from aegis.fabric.types import STATE_UNAVAILABLE


def utc_dt(year: int = 2025) -> datetime:
    return datetime(year, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def make_record(
    *,
    session_ref: str = "session-1",
    execution_ref: str = "exec-1",
    execution_attempt_id: str = "attempt-1",
    record_class: str = CLASS_TARGET_OBSERVATION,
    record_kind: str = KIND_POSITIVE,
    execution_mode: str = MODE_AUTHORITATIVE_FABRIC,
    commitment: str = RECORD_COMMITMENT_DURABLE,
    process_boot_id: Optional[str] = "boot-1",
    adapter_id: str = "ADP-1",
    adapter_version: str = "2.0",
    normalizer_schema_version: str = "1.0",
    provider_id: str = "PROV-1",
    provider_version: str = "1.0",
    evidence_refs: tuple[str, ...] = ("evid:x:ev:1",),
    semantic_payload: Optional[dict] = None,
    **overrides,
) -> ObservationRecord:
    producer = adapter_id or "_NO_ADAPTER"
    if record_class == CLASS_COVERAGE_FACT or record_class == CLASS_POLICY_FACT:
        adapter_id = None
        adapter_version = None
        normalizer_schema_version = None
        provider_id = None
        provider_version = None
        producer = "_NONE"
    if record_class == CLASS_REVIEW_FACT:
        adapter_id = None
        adapter_version = None
        normalizer_schema_version = None
        provider_id = "REVIEW-PROV"
        producer = "_REVIEW"
        ev_refs = ()
    observation_id = derive_observation_id(
        session_ref=session_ref,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_class=record_class,
        record_kind=record_kind,
        producer_id=producer,
        producer_version=str((adapter_version or provider_version) or "none"),
        local_record_key=record_class + "-" + record_kind,
    )
    record = ObservationRecord(
        observation_id=observation_id,
        record_class=record_class,
        record_kind=record_kind,
        observed_at_utc=utc_dt(),
        execution_mode=execution_mode,
        capability_id="CAP-1",
        operation_id="OP-1",
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        commitment=commitment,
        process_boot_id=process_boot_id,
        provider_id=provider_id,
        adapter_id=adapter_id,
        provider_version=provider_version,
        adapter_version=adapter_version,
        normalizer_schema_version=normalizer_schema_version,
        target_refs=("tgt-1",),
        evidence_refs=evidence_refs,
        raw_artifact_refs=tuple(
            f"artifact:{ref}" for ref in evidence_refs
        ),
        semantic_payload=(
            semantic_payload
            if semantic_payload is not None
            else {"polarity": record_kind}
        ),
        **overrides,
    )
    return record


# ---------------------------------------------------------------------------
# FX-018: record taxonomy + UNTESTED coverage-obligation gate
# ---------------------------------------------------------------------------


class TestFX018RecordTaxonomy:
    """COVERAGE_FACT/POLICY_FACT never findings; UNTESTED needs obligation."""

    def test_coverage_fact_never_finding(self) -> None:
        record = make_record(record_class=CLASS_COVERAGE_FACT,
                             record_kind=KIND_COULD_NOT_TEST,
                             derivation_rule_id="rule-doubtful")
        assert render_as_security_finding(record) is False

    def test_policy_fact_never_finding(self) -> None:
        record = make_record(record_class=CLASS_POLICY_FACT,
                             record_kind=KIND_DENIED,
                             derivation_rule_id="rule-doubtful")
        assert render_as_security_finding(record) is False

    def test_target_only_finding_with_explicit_derivation(self) -> None:
        record = make_record(
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            derivation_rule_id="derive:rule:1",
            input_refs=("input-1",),
        )
        assert render_as_security_finding(record) is True

    def test_target_without_derivation_is_eligible_not_finding(self) -> None:
        record = make_record()
        assert finding_eligible(record) is True
        assert render_as_security_finding(record) is False

    def test_untested_requires_explicit_obligation(self) -> None:
        assert may_commit_untested(
            obligation=COVERAGE_OBLIGATION_EXPLICITLY_REQUESTED
        ) is True
        assert may_commit_untested(obligation="NONE") is False

    def test_untested_with_obligation_gate(self) -> None:
        require_untested_obligation(
            obligation=COVERAGE_OBLIGATION_EXPLICITLY_REQUESTED
        )
        with pytest.raises(UnknownCoverageObligation):
            require_untested_obligation(obligation="NO_OBLIGATION")

    def test_unselected_candidate_never_untested(self) -> None:
        assert may_commit_untested(
            obligation=COVERAGE_OBLIGATION_ASSESSMENT_PLAN,
            unselected_resolution_candidate=True,
        ) is False

    def test_untested_belongs_to_coverage_class(self) -> None:
        record = make_record(record_class=CLASS_COVERAGE_FACT,
                             record_kind=KIND_UNTESTED)
        assert record.record_class == CLASS_COVERAGE_FACT
        assert render_as_security_finding(record) is False


# ---------------------------------------------------------------------------
# FX-027: negative_meaning discipline
# ---------------------------------------------------------------------------


class TestFX027NegativeMeaning:
    """NEGATIVE always carries a bounded op-specific meaning."""

    def test_missing_meaning_rejected(self) -> None:
        with pytest.raises(NegativeMeaningViolation):
            validate_negative_meaning("")

    def test_bounded_meaning_accepted(self) -> None:
        validate_negative_meaning("PORT_NOT_OBSERVED_UNDER_TESTED_CONDITIONS")

    def test_safety_assertion_rejected_without_certification(self) -> None:
        for meaning in FORBIDDEN_NEGATIVE_MEANINGS:
            with pytest.raises(NegativeMeaningViolation):
                validate_negative_meaning(meaning)

    def test_require_negative_meaning_on_record(self) -> None:
        record = make_record(record_kind=KIND_NEGATIVE,
                             negative_meaning=None)
        with pytest.raises(NegativeMeaningViolation):
            require_negative_meaning(record)

    def test_positive_record_skips_meaning(self) -> None:
        record = make_record(record_kind=KIND_POSITIVE)
        require_negative_meaning(record)


# ---------------------------------------------------------------------------
# FX-031: REVIEW_FACT never automated evidence
# ---------------------------------------------------------------------------


class TestFX031ReviewFactNotAutomated:
    """human-review-required never rendered as automated evidence."""

    def test_human_review_required_not_automated(self) -> None:
        record = make_record(record_class=CLASS_REVIEW_FACT,
                             record_kind=KIND_HUMAN_REVIEW_REQUIRED,
                             reviewer_ref="reviewer-1")
        assert render_as_automated_evidence(record) is False

    def test_machine_target_is_automated_evidence(self) -> None:
        record = make_record(record_class=CLASS_TARGET_OBSERVATION)
        assert render_as_automated_evidence(record) is True


# ---------------------------------------------------------------------------
# FX-022: evidence boundary
# ---------------------------------------------------------------------------


class TestFX022EvidenceBoundary:
    """Raw provider output reaches records only as sanitized evidence refs."""

    def test_redaction_changes_stored_digest(self) -> None:
        store = EvidenceStore()
        evidence = store.capture(
            evidence_ref="evid:s1:ev:1",
            source_bytes=b"RAW PROBE OUTPUT: token=aks-secret-123",
            redact_secrets={"aks-secret-123": "AWS_KEY"},
            max_bytes=1024,
        )
        assert evidence.source_digest != evidence.stored_evidence_digest
        record = make_record(evidence_refs=(evidence.evidence_ref,))
        assert record.evidence_refs == (evidence.evidence_ref,)
        assert record.semantic_payload.get("polarity") == KIND_POSITIVE

    def test_duplicate_evidence_ref_rejected(self) -> None:
        store = EvidenceStore()
        store.capture(evidence_ref="evid:s1:ev:2",
                      source_bytes=b"x", redact_secrets={}, max_bytes=10)
        with pytest.raises(DuplicateEvidenceRef):
            store.capture(evidence_ref="evid:s1:ev:2",
                          source_bytes=b"y", redact_secrets={}, max_bytes=10)


# ---------------------------------------------------------------------------
# FX-038: redaction round-trip (at evidence boundary and in events/payloads)
# ---------------------------------------------------------------------------


class TestFX038RedactionRoundTrip:
    """Credentials never reappear after redaction (round-trip clean)."""

    def test_redacted_source_digest_differs(self) -> None:
        store = EvidenceStore()
        evidence = store.capture(
            evidence_ref="evid:s1:ev:3",
            source_bytes=b"token=aks-secret-123",
            redact_secrets={"aks-secret-123": "AWS_KEY"},
            max_bytes=1024,
        )
        assert "aks-secret-123" not in (
            evidence.stored_evidence_digest + evidence.transformation_provenance[0]
        )

    def test_source_and_stored_digests_distinct(self) -> None:
        store = EvidenceStore()
        evidence = store.capture(
            evidence_ref="evid:s1:ev:4",
            source_bytes=b"ak=abc123 sk=xyz789",
            redact_secrets={"abc123": "AWS_KEY", "xyz789": "AWS_SECRET"},
            max_bytes=1024,
        )
        assert evidence.source_digest != evidence.stored_evidence_digest


# ---------------------------------------------------------------------------
# FX-037: observation/event ID collision domain + integrity guard
# ---------------------------------------------------------------------------


class TestFX037CollisionDomain:
    """Deterministic, idempotent, secret-safe ids; corruption fails closed."""

    def _target_id(self, *, session_ref: str, execution_ref: str,
                   attempt: str, producer_version: str = "2.0",
                   local_key: str = "TARGET_OBSERVATION-POSITIVE") -> str:
        return derive_observation_id(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=attempt,
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            producer_id="ADP-1",
            producer_version=producer_version,
            local_record_key=local_key,
        )

    def test_same_attempt_same_id(self) -> None:
        id_a = self._target_id(session_ref="s1", execution_ref="e1",
                               attempt="a1")
        id_b = self._target_id(session_ref="s1", execution_ref="e1",
                               attempt="a1")
        assert id_a == id_b

    def test_different_attempt_same_execution_different_id(self) -> None:
        id_a = self._target_id(session_ref="s1", execution_ref="e1",
                               attempt="a1")
        id_b = self._target_id(session_ref="s1", execution_ref="e1",
                               attempt="a2")
        assert id_a != id_b

    def test_different_execution_different_id(self) -> None:
        id_a = self._target_id(session_ref="s1", execution_ref="e1",
                               attempt="a1")
        id_b = self._target_id(session_ref="s1", execution_ref="e2",
                               attempt="a1")
        assert id_a != id_b

    def test_different_session_no_collision(self) -> None:
        id_a = self._target_id(session_ref="s1", execution_ref="e1",
                               attempt="a1")
        id_b = self._target_id(session_ref="s2", execution_ref="e1",
                               attempt="a1")
        assert id_a != id_b

    def test_producer_version_change_deterministic(self) -> None:
        id_a = self._target_id(session_ref="s1", execution_ref="e1",
                               attempt="a1", producer_version="2.0")
        id_b = self._target_id(session_ref="s1", execution_ref="e1",
                               attempt="a1", producer_version="2.1")
        assert id_a != id_b

    def test_raw_secret_never_in_id(self) -> None:
        secret = "SERVER-SECRET-ABCDEF"
        derived = derive_observation_id(
            session_ref="s1",
            execution_ref="e1",
            execution_attempt_id="a1",
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            producer_id="ADP-1",
            producer_version="2.0",
            local_record_key="local-key",
        )
        assert secret not in derived
        assert all(ch in "0123456789abcdef-fabricobservation:" for ch in derived)

    def test_same_id_same_payload_is_noop(self) -> None:
        store = RecordStore(session_ref="s1", process_boot_id="boot-1")
        record_a = make_record(session_ref="s1")
        record_b = make_record(session_ref="s1")
        assert store.put(record_a) == WRITE_STATUS_WRITTEN
        assert store.put(record_b) == WRITE_STATUS_IDEMPOTENT_NOOP
        assert store.record_count() == 1

    def test_same_id_different_payload_conflict(self) -> None:
        store = RecordStore(session_ref="s1", process_boot_id="boot-1")
        record_a = make_record(session_ref="s1",
                               semantic_payload={"polarity": "POSITIVE"})
        record_b = make_record(session_ref="s1",
                               semantic_payload={"polarity": "NEGATIVE"})
        assert store.put(record_a) == WRITE_STATUS_WRITTEN
        with pytest.raises(IntegrityConflictError):
            store.put(record_b)
        assert store.get(record_a.observation_id) == record_a
        assert store.record_count() == 1


# ---------------------------------------------------------------------------
# FX-023: DT projection basis is session+restart isolated
# ---------------------------------------------------------------------------


class TestFX023ProjectionIsolation:
    """DT projection basis does not re-target across sessions/restarts."""

    def test_projection_basis_includes_session_and_boot(self) -> None:
        store = RecordStore(session_ref="s1", process_boot_id="boot-1")
        assert store.projection_basis() == ("s1", "boot-1")

    def test_restart_changes_projection_basis(self) -> None:
        store = RecordStore(session_ref="s1", process_boot_id="boot-1")
        record = make_record(session_ref="s1", process_boot_id="boot-1")
        store.put(record)
        restarted = store.rebase_after_restart(new_boot_id="boot-2")
        assert restarted.process_boot_id == "boot-2"
        assert restarted.projection_basis() == ("s1", "boot-2")

    def test_different_session_no_projection_basis_confusion(self) -> None:
        store_a = RecordStore(session_ref="sA", process_boot_id="boot-1")
        store_b = RecordStore(session_ref="sB", process_boot_id="boot-1")
        assert store_a.projection_basis() != store_b.projection_basis()


# ---------------------------------------------------------------------------
# FX-024: no cross-session contamination of records
# ---------------------------------------------------------------------------


class TestFX024CrossSession:
    """Records written into one session stay there."""

    def test_cross_session_write_rejected(self) -> None:
        store = RecordStore(session_ref="sA", process_boot_id="boot-1")
        record = make_record(session_ref="sB")
        with pytest.raises(CrossSessionError):
            store.put(record)

    def test_own_session_write_ok(self) -> None:
        store = RecordStore(session_ref="sA", process_boot_id="boot-1")
        record = make_record(session_ref="sA")
        assert store.put(record) == WRITE_STATUS_WRITTEN

    def test_durable_records_session_scoped(self) -> None:
        store = RecordStore(session_ref="sA", process_boot_id="boot-1")
        record = make_record(session_ref="sA")
        store.put(record)
        assert store.durable_records()[0].session_ref == "sA"


# ---------------------------------------------------------------------------
# FX-040: durable records survive restart; ephemeral rebuilt; no corruption
# ---------------------------------------------------------------------------


class TestFX040RestartPersistence:
    """Durable survives; ephemeral rebuilt; ids unchanged on restart."""

    def test_durable_survives_restart(self) -> None:
        store = RecordStore(session_ref="s1", process_boot_id="boot-1")
        durable = make_record(session_ref="s1", process_boot_id="boot-1",
                              commitment=RECORD_COMMITMENT_DURABLE)
        store.put(durable)
        restarted = store.rebase_after_restart(new_boot_id="boot-2")
        assert restarted.get(durable.observation_id) == durable
        assert restarted.process_boot_id == "boot-2"

    def test_ephemeral_dropped_on_restart(self) -> None:
        store = RecordStore(session_ref="s1", process_boot_id="boot-1")
        durable = make_record(session_ref="s1", process_boot_id="boot-1",
                              commitment=RECORD_COMMITMENT_DURABLE)
        ephemeral = make_record(session_ref="s1", process_boot_id="boot-1",
                                record_kind=KIND_INCONCLUSIVE,
                                commitment=RECORD_COMMITMENT_EPHEMERAL)
        store.put(durable)
        store.put(ephemeral)
        restarted = store.rebase_after_restart(new_boot_id="boot-2")
        assert restarted.get(durable.observation_id) == durable
        assert restarted.get(ephemeral.observation_id) is None

    def test_no_corruption_after_restart(self) -> None:
        store = RecordStore(session_ref="s1", process_boot_id="boot-1")
        durable = make_record(session_ref="s1", process_boot_id="boot-1")
        store.put(durable)
        restarted = store.rebase_after_restart(new_boot_id="boot-2")
        assert restarted.get(durable.observation_id).record_kind == KIND_POSITIVE
        assert canonical_payload_digest(restarted.get(durable.observation_id)) \
            == canonical_payload_digest(durable)


# ---------------------------------------------------------------------------
# FX-043: shadow/diagnostic record never enters customer truth
# ---------------------------------------------------------------------------


class TestFX043TruthQuarantine:
    """Comparison records are quarantined from customer truth."""

    def test_shadow_plan_quarantined(self) -> None:
        record = make_record(execution_mode=MODE_SHADOW_PLAN)
        assert truth_quarantine_allows(record) is False
        with pytest.raises(TruthQuarantineViolation):
            assert_truth_eligible(record)

    def test_shadow_import_quarantined(self) -> None:
        record = make_record(execution_mode=MODE_SHADOW_IMPORT)
        assert truth_quarantine_allows(record) is False

    def test_dual_run_diagnostic_quarantined(self) -> None:
        record = make_record(execution_mode=MODE_DUAL_RUN_DIAGNOSTIC)
        assert truth_quarantine_allows(record) is False

    def test_authoritative_eligible(self) -> None:
        for mode in (MODE_AUTHORITATIVE_FABRIC, MODE_AUTHORITATIVE_LEGACY):
            record = make_record(execution_mode=mode)
            assert truth_quarantine_allows(record) is True

    def test_shadow_record_not_finding_eligible(self) -> None:
        shadow = make_record(execution_mode=MODE_SHADOW_IMPORT,
                             derivation_rule_id="rule-1")
        assert render_as_security_finding(shadow) is False

    def test_comparison_modes_cover_all_quarantine(self) -> None:
        for mode in COMPARISON_MODES:
            record = make_record(execution_mode=mode)
            assert truth_quarantine_allows(record) is False


# ---------------------------------------------------------------------------
# FX-051: cause-specific UNAVAILABLE terminalization
# ---------------------------------------------------------------------------


class TestFX051CauseSpecificUnavailable:
    """UNAVAILABLE maps by cause, never blindly to PROVIDER_UNAVAILABLE."""

    def test_provider_readiness_cause(self) -> None:
        cls, kind, reason = unavailable_coverage_fact(
            cause=UNAVAILABLE_CAUSE_PROVIDER_READINESS,
            execution_mode=MODE_AUTHORITATIVE_FABRIC,
        )
        assert cls == CLASS_COVERAGE_FACT
        assert kind == KIND_PROVIDER_UNAVAILABLE

    def test_legacy_source_cause_shadow_import(self) -> None:
        cls, kind, reason = unavailable_coverage_fact(
            cause=UNAVAILABLE_CAUSE_LEGACY_SOURCE_UNAVAILABLE,
            execution_mode=MODE_SHADOW_IMPORT,
        )
        assert cls == CLASS_COVERAGE_FACT
        assert kind == KIND_COULD_NOT_TEST
        assert reason == UNAVAILABLE_CAUSE_LEGACY_SOURCE_UNAVAILABLE

    def test_legacy_source_cause_wrong_mode_rejected(self) -> None:
        with pytest.raises(UnknownUnavailableCause):
            unavailable_coverage_fact(
                cause=UNAVAILABLE_CAUSE_LEGACY_SOURCE_UNAVAILABLE,
                execution_mode=MODE_AUTHORITATIVE_FABRIC,
            )

    def test_unknown_cause_rejected(self) -> None:
        with pytest.raises(UnknownUnavailableCause):
            unavailable_coverage_fact(cause="MYSTERY",
                                      execution_mode=MODE_AUTHORITATIVE_FABRIC)


# ---------------------------------------------------------------------------
# Envelope enforcement (class-aware provenance)
# ---------------------------------------------------------------------------


class TestEnvelope:
    """Class-aware provenance envelope is enforced at put time."""

    def test_machine_target_requires_adapter(self) -> None:
        record = make_record(adapter_id=None, adapter_version=None,
                             normalizer_schema_version=None)
        with pytest.raises(EnvelopeViolation):
            validate_record_envelope(record)

    def test_kind_class_mismatch_rejected(self) -> None:
        record = make_record(record_class=CLASS_TARGET_OBSERVATION,
                             record_kind=KIND_DENIED)
        with pytest.raises(EnvelopeViolation):
            validate_record_envelope(record)

    def test_human_review_target_requires_reviewer(self) -> None:
        record = make_record(adapter_id="NOT_APPLICABLE", reviewer_ref=None)
        with pytest.raises(EnvelopeViolation):
            validate_record_envelope(record)

    def test_machine_target_requires_evidence_refs(self) -> None:
        record = make_record(evidence_refs=())
        with pytest.raises(EnvelopeViolation):
            validate_record_envelope(record)

    def test_store_rejects_bad_envelope(self) -> None:
        store = RecordStore(session_ref="s1", process_boot_id="boot-1")
        record = make_record(session_ref="s1", adapter_id=None,
                             adapter_version=None,
                             normalizer_schema_version=None)
        with pytest.raises(EnvelopeViolation):
            store.put(record)


# ---------------------------------------------------------------------------
# SR-4: durable atomic RecordStore persistence (fresh-process recovery)
# ---------------------------------------------------------------------------


class TestSR4DurableRecordStore:
    """A store created at a store_path loads its durable records from disk."""

    def test_durable_round_trip_reload(self, tmp_path) -> None:
        path = tmp_path / "records.json"
        store = RecordStore(session_ref="s1", process_boot_id="boot-1",
                            store_path=path)
        record = make_record(session_ref="s1", process_boot_id="boot-1",
                             semantic_payload={"severity": "high",
                                               "confidence": "medium"})
        assert store.put(record) == WRITE_STATUS_WRITTEN

        fresh = RecordStore(session_ref="s1", process_boot_id="boot-x",
                            store_path=path)
        loaded = fresh.get(record.observation_id)
        assert loaded is not None
        assert loaded.record_kind == record.record_kind
        assert loaded.semantic_payload == {"severity": "high",
                                           "confidence": "medium"}
        assert loaded.observed_at_utc == record.observed_at_utc
        assert fresh.record_count() == 1

    def test_replay_after_reload_is_noop(self, tmp_path) -> None:
        path = tmp_path / "records.json"
        first = RecordStore(session_ref="s1", store_path=path)
        record = make_record(session_ref="s1")
        first.put(record)
        fresh = RecordStore(session_ref="s1", store_path=path)
        assert fresh.put(make_record(session_ref="s1")) \
            == WRITE_STATUS_IDEMPOTENT_NOOP

    def test_ephemeral_not_persisted(self, tmp_path) -> None:
        path = tmp_path / "records.json"
        store = RecordStore(session_ref="s1", store_path=path)
        ephemeral = make_record(session_ref="s1",
                                record_kind=KIND_INCONCLUSIVE,
                                commitment=RECORD_COMMITMENT_EPHEMERAL)
        store.put(ephemeral)
        fresh = RecordStore(session_ref="s1", store_path=path)
        assert fresh.record_count() == 0

    def test_wrong_session_file_ignored(self, tmp_path) -> None:
        path = tmp_path / "records.json"
        writer = RecordStore(session_ref="sA", store_path=path)
        writer.put(make_record(session_ref="sA"))
        reader = RecordStore(session_ref="sB", store_path=path)
        assert reader.record_count() == 0

    def test_corrupt_file_starts_fresh(self, tmp_path) -> None:
        path = tmp_path / "records.json"
        path.write_text("{not-json", encoding="utf-8")
        store = RecordStore(session_ref="s1", store_path=path)
        assert store.record_count() == 0

    def test_rebase_after_restart_loads_from_disk(self, tmp_path) -> None:
        path = tmp_path / "records.json"
        store = RecordStore(session_ref="s1", process_boot_id="boot-1",
                            store_path=path)
        durable = make_record(session_ref="s1", process_boot_id="boot-1")
        store.put(durable)
        restarted = store.rebase_after_restart(new_boot_id="boot-2")
        assert restarted.process_boot_id == "boot-2"
        assert restarted.get(durable.observation_id) == durable

    def test_integrity_conflict_persisted(self, tmp_path) -> None:
        path = tmp_path / "records.json"
        store = RecordStore(session_ref="s1", store_path=path)
        record_a = make_record(session_ref="s1",
                               semantic_payload={"polarity": "POSITIVE"})
        record_b = make_record(session_ref="s1",
                               semantic_payload={"polarity": "NEGATIVE"})
        store.put(record_a)
        with pytest.raises(IntegrityConflictError):
            store.put(record_b)
        fresh = RecordStore(session_ref="s1", store_path=path)
        assert fresh.integrity_conflicts() == (
            (record_a.observation_id, "attempt-1"),
        )


class TestSR4DurableEvidenceStore:
    """Evidence metadata round-trips through an atomic store file."""

    def test_evidence_round_trip_reload(self, tmp_path) -> None:
        path = tmp_path / "evidence.json"
        store = EvidenceStore(store_path=path)
        store.capture(evidence_ref="evid:s1:ev:9", source_bytes=b"secret=abc",
                      redact_secrets={"abc": "REDACTED"}, max_bytes=1024)
        fresh = EvidenceStore(store_path=path)
        loaded = fresh.get("evid:s1:ev:9")
        assert loaded is not None
        assert loaded.source_digest == store.get("evid:s1:ev:9").source_digest
        assert loaded.evidence_ref == "evid:s1:ev:9"


# ---------------------------------------------------------------------------
# SR-4: fresh-process recovery (a REAL separate interpreter, producer un-imported)
# ---------------------------------------------------------------------------

_FRESH_PROCESS_SCRIPT = r"""
import sys
from pathlib import Path

# The recovery/correlation reader imports ONLY the record module. Neither the
# risk-ranking producer nor the capability conduit is imported here, so any
# exclusion of ranking-derived records is deterministic read-time behavior.
from aegis.fabric.records import (
    RANKING_DERIVATION_IDS,
    RANKING_DERIVATION_RULE_ID,
    WRITE_STATUS_IDEMPOTENT_NOOP,
    RecordStore,
    render_as_security_finding,
    source_finding,
)

path = Path(sys.argv[1])
store = RecordStore(session_ref="s1", store_path=path)
records = list(store.records())
assert len(records) == 2, f"expected 2 durable records, got {len(records)}"
assert RANKING_DERIVATION_RULE_ID in RANKING_DERIVATION_IDS

by_rule = {}
for rec in records:
    if rec.derivation_rule_id == RANKING_DERIVATION_RULE_ID:
        # ranking-derived records stay excluded without the producer import
        assert render_as_security_finding(rec) is False, rec.observation_id
        assert source_finding(rec) is False, rec.observation_id
    elif rec.derivation_rule_id == "correlation:rule:1":
        # a generic derived record is STILL a real finding/source
        assert render_as_security_finding(rec) is True, rec.observation_id
        assert source_finding(rec) is True, rec.observation_id
    else:  # pragma: no cover - unexpected seeded record
        raise AssertionError(f"unexpected record: {rec.observation_id}")
    by_rule[rec.derivation_rule_id] = rec.observation_id

# Replay an already-persisted record: idempotent no-op, existing records kept.
target = store.get(by_rule[RANKING_DERIVATION_RULE_ID])
assert store.put(target) == WRITE_STATUS_IDEMPOTENT_NOOP
assert len(store.records()) == 2

# A second fresh load still sees the full set (replay did not corrupt/expand).
reloaded = RecordStore(session_ref="s1", store_path=path)
assert len(reloaded.records()) == 2
assert reloaded.get(by_rule[RANKING_DERIVATION_RULE_ID]) is not None
assert reloaded.get(by_rule["correlation:rule:1"]) is not None
print("FRESH-PROCESS-OK")
"""


class TestSR4FreshProcessRecovery:
    """Recovery evidence from an actual separate interpreter.

    Same-interpreter "fresh" stores do not prove process-boundary recovery, so
    these tests spawn a real ``python`` child that imports only the record
    reader — never ``risk_rank``/``capability_app`` — and validates persisted
    ranking exclusion plus replay preservation from disk.
    """

    def _run_fresh_process(self, path: Path) -> subprocess.CompletedProcess:
        root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            [str(root), env.get("PYTHONPATH", "")]
        )
        return subprocess.run(
            [sys.executable, "-c", _FRESH_PROCESS_SCRIPT, str(path)],
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def test_fresh_process_loads_ranking_exclusion_and_replay(
            self, tmp_path) -> None:
        path = tmp_path / "records.json"
        store = RecordStore(session_ref="s1", store_path=path)
        store.put(make_record(
            session_ref="s1",
            derivation_rule_id=RANKING_DERIVATION_RULE_ID,
            input_refs=("input-1",),
        ))
        store.put(make_record(
            session_ref="s1",
            execution_ref="exec:corr-1",
            execution_attempt_id="attempt:corr-1",
            derivation_rule_id="correlation:rule:1",
            input_refs=("input-1",),
        ))
        proc = self._run_fresh_process(path)
        assert proc.returncode == 0, (
            f"fresh-process failed\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
        assert "FRESH-PROCESS-OK" in proc.stdout


# ---------------------------------------------------------------------------
# P3-09: ranking-derived records are never new security findings
# ---------------------------------------------------------------------------


class TestP3_09RankingDerivationGuard:
    """A prioritization pass can never re-render its own output as findings.

    Classification is deterministic from the record's ``derivation_rule_id`` at
    read time: ``RANKING_DERIVATION_IDS`` is a module constant in records.py,
    so a process that imports only the record reader still excludes ranking
    records (no producer engine import required).
    """

    def test_generic_derived_target_still_finding(self) -> None:
        record = make_record(derivation_rule_id="derive:rule:2",
                             input_refs=("input-1",))
        assert render_as_security_finding(record) is True

    def test_ranking_derived_target_never_finding(self) -> None:
        record = make_record(derivation_rule_id=RANKING_DERIVATION_RULE_ID,
                             input_refs=("input-1",))
        assert render_as_security_finding(record) is False

    def test_ranking_derived_excluded_from_source_findings(self) -> None:
        record = make_record(derivation_rule_id=RANKING_DERIVATION_RULE_ID,
                             input_refs=("input-1",))
        assert source_finding(record) is False

    def test_rule_id_is_module_constant(self) -> None:
        assert RANKING_DERIVATION_IDS == frozenset({RANKING_DERIVATION_RULE_ID})
        assert RANKING_DERIVATION_RULE_ID == "EXV-AEGIS-PRIORITIZATION-1.0"

    def test_plain_source_target_is_source_finding(self) -> None:
        record = make_record()
        assert finding_eligible(record) is True
        assert source_finding(record) is True

    def test_coverage_fact_never_source_finding(self) -> None:
        record = make_record(record_class=CLASS_COVERAGE_FACT,
                             record_kind=KIND_COULD_NOT_TEST,
                             derivation_rule_id="rule-x")
        assert source_finding(record) is False


# ---------------------------------------------------------------------------
# P3-09: record → risk_rank finding-dict conversion bridge
# ---------------------------------------------------------------------------


class TestRecordToFindingDict:
    """ObservationRecords map to the finding shape rank_findings consumes."""

    def test_maps_core_identity(self) -> None:
        record = make_record(session_ref="s1")
        d = record_to_finding_dict(record)
        assert d["observation_id"] == record.observation_id
        assert d["capability_id"] == "CAP-1"
        assert d["operation_id"] == "OP-1"
        assert d["record_class"] == CLASS_TARGET_OBSERVATION
        assert d["record_kind"] == KIND_POSITIVE
        assert d["truth_authority_ceiling"] == (
            record.truth_authority_ceiling or "RECORD"
        )
        assert d["evidence_refs"] == record.evidence_refs

    def test_maps_semantic_payload_severity_confidence(self) -> None:
        record = make_record(
            semantic_payload={"severity": "high", "confidence": "medium"})
        d = record_to_finding_dict(record)
        assert d["severity"] == "high"
        assert d["confidence"] == "medium"

    def test_maps_name_from_description(self) -> None:
        record = make_record(
            semantic_payload={"description": "hard-coded AWS key"})
        d = record_to_finding_dict(record)
        assert d["name"] == "hard-coded AWS key"

    def test_maps_osv_cvss_from_structured_severity(self) -> None:
        record = make_record(semantic_payload={
            "severity": ({"type": "CVSS_V3",
                          "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},),
            "vulnerability_id": "GHSA-xxxx",
            "aliases": ("CVE-2026-0001",),
        })
        d = record_to_finding_dict(record)
        assert d["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        assert d["name"] == "GHSA-xxxx"
        assert d["tags"] == ["CVE-2026-0001"]

    def test_missing_metadata_omitted_not_fabricated(self) -> None:
        record = make_record(semantic_payload={"polarity": "POSITIVE"})
        d = record_to_finding_dict(record)
        assert "severity" not in d
        assert "confidence" not in d
        assert "cvss_vector" not in d
        assert "cwe" not in d