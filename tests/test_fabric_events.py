"""Tests for aegis.fabric.events (FX-035, 02C slice).

Covers: unregistered event type fail-closed gate, registration then emission,
unknown type rejection, catalogue containment, and envelope structure.
"""

from __future__ import annotations

import pytest

from aegis.fabric.events import EventRegistry, UnregisteredEventType, FABRIC_EVENT_TYPES


# ---------------------------------------------------------------------------
# FX-035: new event type only emitted after registration
# ---------------------------------------------------------------------------


class TestFX035EmissionGate:
    """Event type must be registered before emission; unregistered → fail-closed."""

    def test_emit_unregistered_type_raises(self) -> None:
        registry = EventRegistry()
        with pytest.raises(UnregisteredEventType, match="fabric.execution.started"):
            registry.emit("fabric.execution.started", {"ref": "x"})

    def test_register_then_emit_succeeds(self) -> None:
        registry = EventRegistry()
        registry.register("fabric.execution.started")
        envelope = registry.emit("fabric.execution.started", {"ref": "x"})
        assert envelope["event_type"] == "fabric.execution.started"
        assert envelope["payload"] == {"ref": "x"}

    def test_emit_unknown_type_not_in_catalogue(self) -> None:
        registry = EventRegistry()
        with pytest.raises(ValueError, match="unknown fabric event type"):
            registry.register("totally.bogus.event")

    def test_catalogue_contains_all_13_types(self) -> None:
        assert len(FABRIC_EVENT_TYPES) == 13
        expected = {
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
        }
        assert FABRIC_EVENT_TYPES == expected

    def test_is_registered_reflects_state(self) -> None:
        registry = EventRegistry()
        assert not registry.is_registered("fabric.execution.started")
        registry.register("fabric.execution.started")
        assert registry.is_registered("fabric.execution.started")

    def test_assert_registered_raises_for_unregistered(self) -> None:
        registry = EventRegistry()
        with pytest.raises(UnregisteredEventType):
            registry.assert_registered("fabric.execution.denied")

    def test_emit_records_in_emitted_log(self) -> None:
        registry = EventRegistry()
        registry.register("fabric.fact.recorded")
        registry.emit("fabric.fact.recorded", {"fact": "a"})
        registry.emit("fabric.fact.recorded", {"fact": "b"})
        assert registry.emitted_count("fabric.fact.recorded") == 2
        assert registry.total_emitted() == 2

    def test_emitted_returns_list_copy(self) -> None:
        registry = EventRegistry()
        registry.register("fabric.execution.state")
        result = registry.emitted("fabric.execution.state")
        result.append({"injected": True})
        assert registry.emitted_count("fabric.execution.state") == 0
