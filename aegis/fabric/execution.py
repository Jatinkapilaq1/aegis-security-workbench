"""Capability Fabric execution layer (02D).

Slice 02D execution surface implements the runtime state-machine guard and
terminal-event contract of capability_execution_model_v1.md:

- FX-026: illegal/contradictory transitions fail closed; INTERRUPTED is
  never surfaced as COMPLETED (no silent terminal remap); exactly one
  finished event per attempt (FRZ5-P0-04).
- FX-036: `fabric.execution.finished` emitted exactly once per attempt for
  every terminal (pre-provider terminals included); `record_class_counts`
  and `record_kind_counts` are BOTH present and cannot be conflated — the
  sum of kinds per class equals the class count (P0-05).
- FX-044: a FABRIC-owned failure/partial/timeout/interrupt/parity problem
  never auto-runs legacy in the same request (rollback is NOT
  same-execution failover, FRZ-P0-04).

This module is additive: it composes `aegis.fabric.types` legality and
`aegis.fabric.events` emission; it never modifies Phase-01 code.

Conventions (repo-wide): frozen dataclasses, vocabularies as frozenset/tuple
constants, pure functions, no enum.Enum, fail-closed by default.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from aegis.fabric.types import (
    ALL_STATES,
    CLASS_TARGET_OBSERVATION,
    RECORD_CLASSES,
    STATE_COMPLETED,
    STATE_FAILED,
    STATE_QUEUED,
    TERMINAL_STATES,
    is_legal_transition,
    is_terminal,
    record_kind_class,
)
from aegis.fabric.events import EventRegistry
from aegis.fabric import events as _events


# ---------------------------------------------------------------------------
# 1. Run-time state-machine guard (FX-026)
# ---------------------------------------------------------------------------

class IllegalTransitionError(Exception):
    """Raised when an unlisted / illegal transition is attempted."""


class SilentTerminalRemapError(Exception):
    """Raised when a terminal is remapped (e.g. INTERRUPTED → COMPLETED)."""


class AttemptState:
    """Mutable attempt state machine; every transition is validated (FX-026)."""

    def __init__(self, execution_attempt_id: str) -> None:
        self.execution_attempt_id = execution_attempt_id
        self.current: str = STATE_QUEUED
        self.terminal: str | None = None
        self._finished_event_emitted = False

    def transition(self, to_state: str) -> str:
        """Apply a transition; fail closed on illegal / contradictory moves."""
        if to_state not in ALL_STATES:
            raise IllegalTransitionError(
                f"unknown target state {to_state!r}"
            )
        if is_terminal(to_state):
            if self.current in TERMINAL_STATES:
                raise SilentTerminalRemapError(
                    f"terminal remap attempted: {self.current} -> {to_state}"
                )
            if not is_legal_transition(self.current, to_state):
                raise IllegalTransitionError(
                    f"illegal transition {self.current} -> {to_state}"
                )
            self.terminal = to_state
            self.current = to_state
            return to_state
        if not is_legal_transition(self.current, to_state):
            raise IllegalTransitionError(
                f"illegal transition {self.current} -> {to_state}"
            )
        self.current = to_state
        return to_state

    def mark_finished_emitted(self) -> None:
        self._finished_event_emitted = True

    @property
    def finished_emitted(self) -> bool:
        return self._finished_event_emitted


# ---------------------------------------------------------------------------
# 2. Terminal event counts (FX-036, P0-05)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FinishedPayload:
    """Canonical `fabric.execution.finished` payload (FX-036)."""

    execution_attempt_id: str
    execution_ref: str
    execution_mode: str
    terminal_state: str
    completion_extent: str
    record_count: int
    record_class_counts: dict[str, int]
    record_kind_counts: dict[str, int]
    target_observation_count: int
    record_refs: tuple[str, ...]

    def verify(self) -> None:
        """Check both count views agree (sum of kinds per class == class count)."""
        if self.record_class_counts is None or self.record_kind_counts is None:
            raise ValueError("class counts and kind counts must BOTH be present (P0-05)")
        if not isinstance(self.record_class_counts, dict) or not isinstance(self.record_kind_counts, dict):
            raise ValueError("class counts and kind counts must BOTH be present (P0-05)")
        total = sum(self.record_class_counts.values())
        if total != self.record_count:
            raise ValueError("record_class_counts sum does not equal record_count")
        for cls in RECORD_CLASSES:
            expected = self.record_class_counts.get(cls, 0)
            kind_sum = sum(
                count for kind, count in self.record_kind_counts.items()
                if record_kind_class(kind) == cls
            )
            if kind_sum != expected:
                raise ValueError(
                    f"sum of kinds per class mismatch for {cls}: {kind_sum} != {expected}"
                )
        if self.target_observation_count != self.record_class_counts.get(
            CLASS_TARGET_OBSERVATION, 0
        ):
            raise ValueError("target_observation_count does not match TARGET_OBSERVATION class count")


def build_finished_payload(*, execution_attempt_id: str, execution_ref: str,
                           execution_mode: str, terminal_state: str,
                           completion_extent: str,
                           records: tuple[tuple[str, str, str], ...]
                           ) -> FinishedPayload:
    """Build the finished-event payload from committed records (FX-036)."""
    class_counts: dict[str, int] = {c: 0 for c in RECORD_CLASSES}
    kind_counts: dict[str, int] = {}
    refs: list[str] = []
    for ref, cls, kind in records:
        refs.append(ref)
        class_counts[cls] = class_counts.get(cls, 0) + 1
        kind_counts[kind] = kind_counts.get(kind, 0) + 1
    return FinishedPayload(
        execution_attempt_id=execution_attempt_id,
        execution_ref=execution_ref,
        execution_mode=execution_mode,
        terminal_state=terminal_state,
        completion_extent=completion_extent,
        record_count=len(records),
        record_class_counts=class_counts,
        record_kind_counts=kind_counts,
        target_observation_count=class_counts.get(CLASS_TARGET_OBSERVATION, 0),
        record_refs=tuple(refs),
    )


# ---------------------------------------------------------------------------
# 3. Exactly-one finished event per attempt (FX-026 / FX-036)
# ---------------------------------------------------------------------------

class DuplicateFinishedEventError(Exception):
    """Raised when a second finished event is emitted for the same attempt."""


class FinishedEventDoor:
    """Enforces exactly one finished event per attempt (FRZ5-P0-04)."""

    def __init__(self) -> None:
        self._delivered: dict[str, FinishedPayload] = {}

    def deliver(self, payload: FinishedPayload,
                event_registry: Optional[EventRegistry] = None) -> str:
        """Emit the finished event once per attempt, fail closed on replay."""
        attempt_id = payload.execution_attempt_id
        if attempt_id in self._delivered:
            raise DuplicateFinishedEventError(
                f"finished event already emitted for attempt {attempt_id!r}"
            )
        payload.verify()
        self._delivered[attempt_id] = payload
        if event_registry is not None and "fabric.execution.finished" in _events.FABRIC_EVENT_TYPES:
            event_registry.emit("fabric.execution.finished", {
                "execution_attempt_id": payload.execution_attempt_id,
                "execution_ref": payload.execution_ref,
                "execution_mode": payload.execution_mode,
                "terminal_state": payload.terminal_state,
                "completion_extent": payload.completion_extent,
                "record_count": payload.record_count,
                "record_class_counts": payload.record_class_counts,
                "record_kind_counts": payload.record_kind_counts,
                "target_observation_count": payload.target_observation_count,
                "record_refs": payload.record_refs,
            })
        return attempt_id

    def emitted_for(self, attempt_id: str) -> bool:
        return attempt_id in self._delivered

    def payload_for(self, attempt_id: str) -> Optional[FinishedPayload]:
        """The payload delivered for a finished attempt, or None.

        Read-side accessor for consumers that must resolve a record back to the
        execution that actually committed it (e.g. the compliance view's
        TESTED boundary). Returning the payload only after ``deliver`` accepted
        it means a consumer can confirm the attempt genuinely finished and that
        the record was among the refs the finished event committed, rather than
        trusting a caller-supplied execution reference.
        """
        return self._delivered.get(attempt_id)

    def finished_attempt_ids(self) -> tuple[str, ...]:
        """Attempt ids that emitted their finished event, sorted."""
        return tuple(sorted(self._delivered))


# ---------------------------------------------------------------------------
# 4. Rollback is NOT same-execution failover (FX-044, FRZ-P0-04)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RollbackDecision:
    """What happens AFTER a FABRIC-owned execution fails/misbehaves."""

    fabric_terminal: str
    auto_run_legacy: bool = False
    ownership_change: str = "SUBSEQUENT_EXECUTION_ONLY"
    reason: str = "FABRIC_OWNED_FAILURE_RECORDED_HONESTLY"


class SameRequestLegacyFallbackError(Exception):
    """Raised when legacy would auto-run in the same request (FX-044)."""


def rollback_decision(fabric_terminal: str,
                      *,
                      attempt_legacy_in_same_request: bool = False,
                      parity_problem: bool = False) -> RollbackDecision:
    """Compute the post-FABRIC rollback decision (FX-044).

    If a FABRIC-owned execution starts, partially runs, fails, times out, is
    interrupted, or detects a parity problem, AEGIS MUST NOT automatically
    execute legacy against the target in the same request. The Fabric result
    is recorded honestly and ownership changes only for a SUBSEQUENT,
    explicitly authorized execution.
    """
    if attempt_legacy_in_same_request:
        raise SameRequestLegacyFallbackError(
            "legacy must never auto-run in the same request after a FABRIC-owned "
            "failure/partial/timeout/interrupt/parity problem (rollback != failover)"
        )
    terminal = fabric_terminal
    if parity_problem and terminal in (STATE_COMPLETED,):
        terminal = STATE_FAILED
    return RollbackDecision(
        fabric_terminal=terminal,
        auto_run_legacy=False,
        ownership_change="SUBSEQUENT_EXECUTION_ONLY",
        reason="FABRIC_OWNED_FAILURE_RECORDED_HONESTLY",
    )


def reject_legacy_auto_fallback() -> None:
    """Fail closed if some caller attempts a same-request legacy fallback."""
    raise SameRequestLegacyFallbackError(
        "legacy auto-fallback in the same request is forbidden"
    )