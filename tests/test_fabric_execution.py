"""Tests for aegis.fabric.execution (02D slice).

Covers: FX-026 (illegal transitions rejected, no silent remap, exactly
one finished event per attempt), FX-036 (finished event count consistency,
record_class_counts and record_kind_counts present and not conflated),
FX-044 (rollback is NOT same-execution failover).
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from aegis.fabric.execution import (
    AttemptState,
    IllegalTransitionError,
    SilentTerminalRemapError,
    FinishedEventDoor,
    FinishedPayload,
    DuplicateFinishedEventError,
    RollbackDecision,
    SameRequestLegacyFallbackError,
    build_finished_payload,
    rollback_decision,
    reject_legacy_auto_fallback,
)
from aegis.fabric.types import (
    STATE_QUEUED,
    STATE_POLICY_CHECKING,
    STATE_READY,
    STATE_STARTING,
    STATE_RUNNING,
    STATE_COMPLETED,
    STATE_FAILED,
    STATE_INTERRUPTED,
    STATE_TIMED_OUT,
    STATE_DENIED,
    STATE_UNAVAILABLE,
    STATE_UNSUPPORTED,
    CLASS_TARGET_OBSERVATION,
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    KIND_POSITIVE,
    KIND_NEGATIVE,
    KIND_COULD_NOT_TEST,
    KIND_DENIED,
    KIND_CANCELLED,
)
from aegis.fabric.events import EventRegistry


# ---------------------------------------------------------------------------
# FX-026: illegal/contradictory transitions rejected; INTERRUPTED never
# surfaced as COMPLETED; exactly one finished event per attempt
# ---------------------------------------------------------------------------


class TestFX026TransitionLegality:
    """Illegal/contradictory transitions are rejected; no terminal remap."""

    def test_legal_admission_sequence(self) -> None:
        s = AttemptState("att-001")
        assert s.current == STATE_QUEUED
        s.transition(STATE_POLICY_CHECKING)
        assert s.current == STATE_POLICY_CHECKING
        s.transition(STATE_READY)
        assert s.current == STATE_READY

    def test_illegal_queued_to_completed_rejected(self) -> None:
        s = AttemptState("att-002")
        with pytest.raises(IllegalTransitionError):
            s.transition(STATE_COMPLETED)

    def test_illegal_completed_to_interrupted_rejected(self) -> None:
        s = AttemptState("att-003")
        s.transition(STATE_POLICY_CHECKING)
        s.transition(STATE_READY)
        s.transition(STATE_STARTING)
        s.transition(STATE_RUNNING)
        s.transition(STATE_COMPLETED)
        with pytest.raises(SilentTerminalRemapError):
            s.transition(STATE_INTERRUPTED)

    def test_terminal_to_another_terminal_rejected(self) -> None:
        s = AttemptState("att-004")
        s.transition(STATE_POLICY_CHECKING)
        s.transition(STATE_READY)
        s.transition(STATE_STARTING)
        s.transition(STATE_RUNNING)
        s.transition(STATE_COMPLETED)
        with pytest.raises(SilentTerminalRemapError):
            s.transition(STATE_FAILED)

    def test_interrupted_to_completed_rejected(self) -> None:
        s = AttemptState("att-005")
        s.transition(STATE_POLICY_CHECKING)
        s.transition(STATE_READY)
        s.transition(STATE_STARTING)
        s.transition(STATE_RUNNING)
        s.transition(STATE_INTERRUPTED)
        with pytest.raises(SilentTerminalRemapError):
            s.transition(STATE_COMPLETED)

    def test_running_to_denied_rejected(self) -> None:
        s = AttemptState("att-006")
        s.transition(STATE_POLICY_CHECKING)
        s.transition(STATE_READY)
        s.transition(STATE_STARTING)
        s.transition(STATE_RUNNING)
        with pytest.raises(IllegalTransitionError):
            s.transition(STATE_DENIED)

    def test_unknown_state_rejected(self) -> None:
        s = AttemptState("att-007")
        with pytest.raises(IllegalTransitionError):
            s.transition("BOGUS_STATE")


# ---------------------------------------------------------------------------
# FX-036: finished event emitted exactly once per attempt; record_class_counts
# and record_kind_counts both present and not conflated; sum of kinds per
# class equals the class count
# ---------------------------------------------------------------------------


class TestFX036FinishedEventCounts:
    """record_class_counts and record_kind_counts are distinct, both present."""

    def test_class_counts_present_and_correct(self) -> None:
        records = (
            ("rec-1", CLASS_TARGET_OBSERVATION, KIND_POSITIVE),
            ("rec-2", CLASS_COVERAGE_FACT, KIND_COULD_NOT_TEST),
            ("rec-3", CLASS_POLICY_FACT, KIND_DENIED),
        )
        payload = build_finished_payload(
            execution_attempt_id="att-1",
            execution_ref="exec-1",
            execution_mode="AUTHORITATIVE_FABRIC",
            terminal_state=STATE_COMPLETED,
            completion_extent="FULL",
            records=records,
        )
        assert payload.record_count == 3
        assert payload.record_class_counts[CLASS_TARGET_OBSERVATION] == 1
        assert payload.record_class_counts[CLASS_COVERAGE_FACT] == 1
        assert payload.record_class_counts[CLASS_POLICY_FACT] == 1

    def test_kind_counts_present_and_correct(self) -> None:
        records = (
            ("rec-1", CLASS_TARGET_OBSERVATION, KIND_POSITIVE),
            ("rec-2", CLASS_TARGET_OBSERVATION, KIND_POSITIVE),
            ("rec-3", CLASS_COVERAGE_FACT, KIND_COULD_NOT_TEST),
        )
        payload = build_finished_payload(
            execution_attempt_id="att-2",
            execution_ref="exec-2",
            execution_mode="AUTHORITATIVE_LEGACY",
            terminal_state=STATE_COMPLETED,
            completion_extent="FULL",
            records=records,
        )
        assert payload.record_kind_counts[KIND_POSITIVE] == 2
        assert payload.record_kind_counts[KIND_COULD_NOT_TEST] == 1

    def test_class_and_kind_counts_not_conflated(self) -> None:
        records = (
            ("rec-1", CLASS_TARGET_OBSERVATION, KIND_POSITIVE),
            ("rec-2", CLASS_COVERAGE_FACT, KIND_CANCELLED),
        )
        payload = build_finished_payload(
            execution_attempt_id="att-3",
            execution_ref="exec-3",
            execution_mode="AUTHORITATIVE_FABRIC",
            terminal_state=STATE_INTERRUPTED,
            completion_extent="NONE",
            records=records,
        )
        payload.verify()

    def test_pre_provider_denied_counts_correct(self) -> None:
        records = (
            ("rec-1", CLASS_POLICY_FACT, KIND_DENIED),
        )
        payload = build_finished_payload(
            execution_attempt_id="att-4",
            execution_ref="exec-4",
            execution_mode="AUTHORITATIVE_LEGACY",
            terminal_state=STATE_DENIED,
            completion_extent="NONE",
            records=records,
        )
        payload.verify()
        assert payload.target_observation_count == 0

    def test_sum_of_kinds_equals_class_count(self) -> None:
        records = (
            ("rec-1", CLASS_TARGET_OBSERVATION, KIND_POSITIVE),
            ("rec-2", CLASS_TARGET_OBSERVATION, KIND_NEGATIVE),
            ("rec-3", CLASS_COVERAGE_FACT, KIND_COULD_NOT_TEST),
        )
        payload = build_finished_payload(
            execution_attempt_id="att-5",
            execution_ref="exec-5",
            execution_mode="AUTHORITATIVE_FABRIC",
            terminal_state=STATE_COMPLETED,
            completion_extent="PARTIAL",
            records=records,
        )
        payload.verify()
        assert payload.record_class_counts[CLASS_TARGET_OBSERVATION] == 2

    def test_kind_not_class_conflation_detected(self) -> None:
        records = (
            ("rec-1", CLASS_TARGET_OBSERVATION, KIND_POSITIVE),
        )
        payload = build_finished_payload(
            execution_attempt_id="att-bad",
            execution_ref="exec-bad",
            execution_mode="AUTHORITATIVE_FABRIC",
            terminal_state=STATE_COMPLETED,
            completion_extent="FULL",
            records=records,
        )
        payload.record_kind_counts[KIND_COULD_NOT_TEST] = 999
        with pytest.raises(ValueError, match="sum of kinds per class mismatch"):
            payload.verify()


# ---------------------------------------------------------------------------
# Exactly one finished event per attempt (FX-026 + FX-036 via EventRegistry)
# ---------------------------------------------------------------------------


class TestFinishedEventDoor:
    """FinishedEventDoor enforces exactly one emit per attempt."""

    def _payload(self, attempt_id: str) -> FinishedPayload:
        return build_finished_payload(
            execution_attempt_id=attempt_id,
            execution_ref=f"exec-{attempt_id}",
            execution_mode="AUTHORITATIVE_FABRIC",
            terminal_state=STATE_COMPLETED,
            completion_extent="FULL",
            records=(),
        )

    def test_first_emit_passes(self) -> None:
        door = FinishedEventDoor()
        reg = EventRegistry()
        reg.register("fabric.execution.finished")
        door.deliver(self._payload("att-1"), reg)
        assert door.emitted_for("att-1")
        assert reg.emitted_count("fabric.execution.finished") == 1

    def test_second_emit_raises(self) -> None:
        door = FinishedEventDoor()
        reg = EventRegistry()
        reg.register("fabric.execution.finished")
        door.deliver(self._payload("att-2"), reg)
        with pytest.raises(DuplicateFinishedEventError):
            door.deliver(self._payload("att-2"), reg)
        assert reg.emitted_count("fabric.execution.finished") == 1


# ---------------------------------------------------------------------------
# FX-044: rollback is NOT same-execution failover
# ---------------------------------------------------------------------------


class TestFX044RollbackNotFailover:
    """FABRIC-owned failure never auto-runs legacy in the same request."""

    def test_no_same_request_legacy_fallback(self) -> None:
        decision = rollback_decision(
            STATE_FAILED,
            attempt_legacy_in_same_request=False,
            parity_problem=False,
        )
        assert decision.auto_run_legacy is False
        assert decision.fabric_terminal == STATE_FAILED

    def test_parity_problem_remaps_to_failed(self) -> None:
        decision = rollback_decision(
            STATE_COMPLETED,
            attempt_legacy_in_same_request=False,
            parity_problem=True,
        )
        assert decision.fabric_terminal == STATE_FAILED

    def test_attempting_same_request_legacy_raises(self) -> None:
        with pytest.raises(SameRequestLegacyFallbackError):
            rollback_decision(
                STATE_FAILED,
                attempt_legacy_in_same_request=True,
            )

    def test_reject_legacy_auto_fallback_guard(self) -> None:
        with pytest.raises(SameRequestLegacyFallbackError):
            reject_legacy_auto_fallback()

    def test_decision_honest_recording(self) -> None:
        decision = rollback_decision(
            STATE_TIMED_OUT,
            attempt_legacy_in_same_request=False,
            parity_problem=False,
        )
        assert decision.fabric_terminal == STATE_TIMED_OUT
        assert decision.ownership_change == "SUBSEQUENT_EXECUTION_ONLY"