"""Fabric event registry and emission gate (FX-035, 02C).

This module provides a registration-based event gate for fabric event types.
New event types MUST be registered here before they can be emitted. The gate
is fail-closed: unregistered types raise ``UnregisteredEventType`` and are
NEVER silently accepted.

Convention note (repo-wide): the codebase models enumerated vocabularies as
frozenset/tuple constants with pure functions, not as enum.Enum classes.
This module follows that convention exactly.
"""

from __future__ import annotations

from typing import Any, Callable


# ---------------------------------------------------------------------------
# 1. Known fabric event types (capability_event_requirements §2)
# ---------------------------------------------------------------------------

FABRIC_EVENT_TYPES: frozenset[str] = frozenset({
    "fabric.resolution.computed",
    "fabric.execution.intent",
    "fabric.execution.authorized",
    "fabric.execution.denied",
    "fabric.provider.selected",
    "fabric.provider.unavailable",
    "fabric.execution.started",
    "fabric.execution.state",
    "fabric.execution.finished",
    "fabric.observation.created",
    "fabric.fact.recorded",
    "fabric.human_review.routed",
    "fabric.human_review.attestation",
})


# ---------------------------------------------------------------------------
# 2. Exceptions
# ---------------------------------------------------------------------------


class UnregisteredEventType(Exception):
    """Raised when an event type is emitted without prior registration (FX-035).

    The gate is fail-closed: unregistered types are NEVER silently accepted.
    """

    def __init__(self, event_type: str) -> None:
        self.event_type = event_type
        super().__init__(f"unregistered fabric event type: {event_type!r}")


# ---------------------------------------------------------------------------
# 3. Event registry
# ---------------------------------------------------------------------------


class EventRegistry:
    """Mutable registry that controls which event types may be emitted.

    Types must be registered via ``register`` before ``emit`` will accept them.
    The registry is separate from the bus to avoid modifying Phase-01 code.

    Usage::

        registry = EventRegistry()
        registry.register("fabric.execution.started")
        registry.emit("fabric.execution.started", {"execution_ref": "..."})
    """

    def __init__(self) -> None:
        self._registered: dict[str, bool] = {}
        self._emitted: dict[str, list[dict[str, Any]]] = {}

    def register(self, event_type: str) -> None:
        """Register an event type for emission.

        Raises ``ValueError`` if the type is not in the known fabric
        event type catalogue.
        """
        if event_type not in FABRIC_EVENT_TYPES:
            raise ValueError(f"unknown fabric event type: {event_type!r}")
        self._registered[event_type] = True

    def is_registered(self, event_type: str) -> bool:
        """Return True if the event type is registered for emission."""
        return self._registered.get(event_type, False)

    def assert_registered(self, event_type: str) -> None:
        """Assert that an event type is registered; raise if not.

        This is the fail-closed gate: ``emit`` calls this before acceptance.
        """
        if not self.is_registered(event_type):
            raise UnregisteredEventType(event_type)

    def emit(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Emit a fabric event if and only if it is registered (FX-035).

        Returns the full event envelope on success.
        Raises ``UnregisteredEventType`` if the type is not registered (fail-closed).
        """
        self.assert_registered(event_type)
        envelope: dict[str, Any] = {
            "event_type": event_type,
            "payload": payload,
        }
        self._emitted.setdefault(event_type, []).append(envelope)
        return envelope

    def emitted(self, event_type: str) -> list[dict[str, Any]]:
        """Return the list of emitted envelopes for a given event type."""
        return list(self._emitted.get(event_type, []))

    def emitted_count(self, event_type: str) -> int:
        """Return the count of emitted envelopes for a given event type."""
        return len(self._emitted.get(event_type, []))

    def total_emitted(self) -> int:
        """Return the total count of emitted envelopes across all types."""
        return sum(len(v) for v in self._emitted.values())
