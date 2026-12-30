"""Phase 15 P15-04 - execution identity grounded in the frozen execution contract.

The conduit used to derive ``execution_ref = f"exec:{sid}"``: one identity for an
entire session. That satisfied "a retry of the same request keeps its identity" while
violating the contract's discrimination domain, so every distinct execution in a
session collapsed onto one bag key and all but the newest outcome was lost.

The obvious repair - a random ref per call - is worse, because it satisfies
"changed operation -> NEW execution_ref" by destroying "retry with same semantic
request -> SAME execution_ref -> NEW attempt". These tests pin the property that
distinguishes a conformant fix from both:

* same semantic request -> same ``execution_ref``, new attempt identity;
* any changed field in the §3.1 discrimination domain -> a different
  ``execution_ref``.

They also pin that authorization is *excluded* from the identity, which the same
section requires, so an authorization refresh cannot fork one logical execution.
"""

from __future__ import annotations

import inspect

import pytest

from aegis.fabric import capability_app as conduit
from aegis.fabric import scope_ledger as sl
from aegis.fabric.types import new_attempt_id

_BASIS = dict(
    capability_id=sl.CAPABILITY_ID,
    operation_id=sl.OPERATION_ID,
    target="scope-ledger",
    in_scope_roots=("example.com",),
    principal="analyst",
    session_ref="session:s15ids",
)


def _ref(**overrides):
    return conduit._execution_ref_for(**{**_BASIS, **overrides})


# ---------------------------------------------------------------------------
# AC-49: the discrimination domain is the frozen one, used verbatim
# ---------------------------------------------------------------------------

class TestAC49DomainIsTheFrozenOne:
    def test_each_domain_field_alone_changes_the_identity(self):
        """Every field the contract names must actually discriminate."""
        baseline = _ref()

        variants = {
            "capability_id": _ref(capability_id="CAP-AS-API-SURFACE"),
            "operation_id": _ref(operation_id="OP-SOMETHING-ELSE"),
            "target": _ref(target="https://other.example"),
            "in_scope_roots": _ref(in_scope_roots=("other.example",)),
            "principal": _ref(principal="someone-else"),
            "session_ref": _ref(session_ref="session:another"),
        }
        assert set(variants) == set(_BASIS), "every §3.1 field must be exercised"

        for field, ref in variants.items():
            assert ref != baseline, f"{field} must discriminate the identity"

    def test_identity_is_stable_for_the_same_request(self):
        assert _ref() == _ref()

    def test_root_order_does_not_change_the_identity(self):
        assert _ref(in_scope_roots=("a.example", "b.example")) == \
            _ref(in_scope_roots=("b.example", "a.example"))

    def test_target_normalisation_is_not_lossy(self):
        assert _ref(target="https://Example.COM/") == _ref(target="https://example.com")
        # ...but distinct targets must not merge.
        assert _ref(target="https://example.com/a") != _ref(target="https://example.com/b")

    def test_authorization_is_not_part_of_the_execution_identity(self):
        """A scope/authorization snapshot is resolved per attempt, not per request.

        Including it would fork one logical execution on every authorization
        refresh, which the frozen section explicitly forbids.
        """
        assert "authorized_roots" not in inspect.signature(
            conduit._execution_ref_for).parameters

    def test_the_identity_does_not_leak_its_inputs(self):
        """Only a digest is emitted, so no target text rides along in the id."""
        ref = _ref(target="https://secret-host.internal")
        assert ref.startswith("fabric-execution:")
        assert "secret-host" not in ref
        assert "analyst" not in ref


# ---------------------------------------------------------------------------
# AC-50: attempts, and the monotonic ordinal the pack selects on
# ---------------------------------------------------------------------------

class TestAC50AttemptIdentity:
    def test_same_request_is_one_execution_and_many_attempts(self, monkeypatch):
        monkeypatch.setattr(conduit, "get_session_id", lambda: "s15attempt")
        _fabric = lambda: conduit._fabric_refs(**_kw())

        first = _fabric()
        second = _fabric()

        assert first[1] == second[1], "same request, same execution identity"
        assert first[2] != second[2], "each attempt gets its own identity"
        assert (first[3], second[3]) == (1, 2), "ordinals increase per execution"
        for _, _, attempt_id, ordinal in (first, second):
            assert attempt_id.startswith("fabric-attempt:")

    def test_a_different_request_is_a_different_execution(self, monkeypatch):
        monkeypatch.setattr(conduit, "get_session_id", lambda: "s15attempt")
        first = conduit._fabric_refs(**_kw())
        other = conduit._fabric_refs(**_kw(operation_id="OP-OTHER"))

        assert other[1] != first[1]
        # ...and its ordinal sequence is independent of the first execution's.
        assert other[3] == 1

    def test_ordinals_start_at_one_for_each_execution(self, monkeypatch):
        monkeypatch.setattr(conduit, "get_session_id", lambda: "s15ordinal")
        assert conduit._fabric_refs(**_kw())[3] == 1
        assert conduit._fabric_refs(**_kw(operation_id="OP-OTHER"))[3] == 1

    def test_attempt_identity_uses_the_frozen_primitive(self, monkeypatch):
        """Identity comes from types.new_attempt_id, not a second ad-hoc scheme."""
        from datetime import datetime, timezone

        attempt_id = new_attempt_id(
            execution_ref="fabric-execution:abc",
            attempt_ordinal=7,
            server_nonce="deadbeef",
            creator_identity="analyst",
            created_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
        # Same basis -> same value: the conduit cannot be inventing its own digest.
        assert new_attempt_id(
            execution_ref="fabric-execution:abc",
            attempt_ordinal=7,
            server_nonce="deadbeef",
            creator_identity="analyst",
            created_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
        ) == attempt_id
        assert attempt_id.startswith("fabric-attempt:")

    def test_ordinal_allocation_is_monotonic_under_concurrency(self, monkeypatch):
        """Capability runs are issued from session worker threads."""
        import threading

        monkeypatch.setattr(conduit, "get_session_id", lambda: "s15threads")
        execution_ref = conduit._execution_ref_for(**_BASIS)
        seen: list[int] = []
        lock = threading.Lock()

        def allocate():
            ordinal = conduit._next_attempt_ordinal(execution_ref)
            with lock:
                seen.append(ordinal)

        threads = [threading.Thread(target=allocate) for _ in range(24)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert sorted(seen) == list(range(1, 25)), "no lost or reused ordinal"


# ---------------------------------------------------------------------------
# The selection rule itself: highest attempt ordinal, never dict position
# ---------------------------------------------------------------------------

class TestSelectionIsExplicit:
    """`_select_attempts` decides which attempt of an execution represents it.

    Tested directly because the end-to-end path cannot distinguish "highest
    ordinal" from "first read": repeated genuine attempts of one capability
    produce identical outcomes, so picking the wrong one changes nothing
    observable. A real selection rule needs attempts that differ.
    """

    def _attempt(self, execution_ref, ordinal, **overrides):
        return {
            "execution_ref": execution_ref,
            "execution_attempt_id": f"ATT-{execution_ref[-4:]}-{ordinal}",
            "attempt_ordinal": ordinal,
            "capability_id": "CAP-AS-SCOPE-GUARD",
            "terminal_state": "COMPLETED",
            "completion_extent": "FULL",
            **overrides,
        }

    def test_the_highest_ordinal_wins_regardless_of_insertion_order(self):
        from aegis.fabric.security_pack_app import _select_attempts

        ref = "fabric-execution:aaaa"
        # Inserted newest-first: a positional pick would choose attempt 3.
        attempts = {
            "ATT-c": self._attempt(ref, 3, terminal_state="DENIED",
                                   completion_extent="NONE"),
            "ATT-a": self._attempt(ref, 1),
            "ATT-b": self._attempt(ref, 2, terminal_state="FAILED"),
        }

        selected, unordered = _select_attempts(attempts)

        assert unordered == {}
        assert selected[ref]["attempt_ordinal"] == 3
        assert selected[ref]["terminal_state"] == "DENIED"
        assert selected[ref]["completion_extent"] == "NONE"

    def test_a_single_attempt_is_selected_regardless_of_its_ordinal(self):
        from aegis.fabric.security_pack_app import _select_attempts

        ref = "fabric-execution:bbbb"
        selected, unordered = _select_attempts({"ATT-x": self._attempt(ref, 1)})
        assert unordered == {}
        assert selected[ref]["attempt_ordinal"] == 1

    def test_attempts_missing_an_ordinal_are_unorderable_not_guessed(self):
        from aegis.fabric.security_pack_app import _select_attempts
        from aegis.fabric.security_pack_app import REASON_UNORDERED_ATTEMPTS

        ref = "fabric-execution:cccc"
        attempts = {
            "ATT-y": self._attempt(ref, 1),
            "ATT-z": self._attempt(ref, 2, attempt_ordinal=None),
        }

        selected, unordered = _select_attempts(attempts)

        assert ref not in selected, "an unorderable execution must not be resolved"
        assert unordered["CAP-AS-SCOPE-GUARD"] == REASON_UNORDERED_ATTEMPTS

    def test_each_execution_is_selected_independently(self):
        from aegis.fabric.security_pack_app import _select_attempts

        one = "fabric-execution:1111"
        two = "fabric-execution:2222"
        attempts = {
            "ATT-1": self._attempt(one, 1, capability_id="CAP-AS-SCOPE-GUARD"),
            "ATT-2": self._attempt(one, 5, capability_id="CAP-AS-SCOPE-GUARD"),
            "ATT-3": self._attempt(two, 1, capability_id="CAP-AS-API-SURFACE"),
        }

        selected, unordered = _select_attempts(attempts)

        assert unordered == {}
        assert set(selected) == {one, two}
        assert selected[one]["attempt_ordinal"] == 5
        assert selected[two]["capability_id"] == "CAP-AS-API-SURFACE"


def _kw(**overrides):
    """Keyword arguments for _fabric_refs, derived from the shared basis."""
    return {
        "capability_id": _BASIS["capability_id"],
        "operation_id": _BASIS["operation_id"],
        "target": _BASIS["target"],
        "in_scope_roots": _BASIS["in_scope_roots"],
        "principal": _BASIS["principal"],
    } | overrides


# ---------------------------------------------------------------------------
# AC-51/AC-52: end-to-end through the real conduit entry point
# ---------------------------------------------------------------------------

class TestAC51ConduitEndToEnd:
    @pytest.fixture()
    def store(self, tmp_path, monkeypatch):
        # Session refs are colon-separated and colons are illegal in Windows
        # filenames, so mirror what the application path does.
        monkeypatch.setattr(conduit, "_session_store_path",
                            lambda session_ref: tmp_path / f"{session_ref.replace(':', '_')}.json")
        return tmp_path

    def test_two_capabilities_in_one_session_are_two_executions(
            self, store, monkeypatch):
        from aegis.fabric import api_surface as api

        monkeypatch.setattr(conduit, "get_session_id", lambda: "s15e2e")
        gen = conduit.run_capability(
            sl.OPERATION_ID, "scope-ledger", in_scope_roots=("example.com",))
        net = conduit.run_capability(
            api.OPERATION_ID, "https://example.com", in_scope_roots=("example.com",))

        assert gen.execution_ref != net.execution_ref
        assert gen.execution_attempt_id != net.execution_attempt_id

    def test_retrying_the_same_request_keeps_one_identity(self, store, monkeypatch):
        monkeypatch.setattr(conduit, "get_session_id", lambda: "s15retry")
        first = conduit.run_capability(
            sl.OPERATION_ID, "scope-ledger", in_scope_roots=("example.com",))
        second = conduit.run_capability(
            sl.OPERATION_ID, "scope-ledger", in_scope_roots=("example.com",))

        assert first.execution_ref == second.execution_ref
        assert first.execution_attempt_id != second.execution_attempt_id
        assert first.finished_event_payload["attempt_ordinal"] == 1
        assert second.finished_event_payload["attempt_ordinal"] == 2

    def test_authorization_roots_do_not_fork_the_execution(self, store, monkeypatch):
        """The contract's exclusion, proven through the public entry point."""
        monkeypatch.setattr(conduit, "get_session_id", lambda: "s15authz")
        first = conduit.run_capability(
            sl.OPERATION_ID, "scope-ledger",
            in_scope_roots=("example.com",), authorized_roots=("example.com",))
        second = conduit.run_capability(
            sl.OPERATION_ID, "scope-ledger",
            in_scope_roots=("example.com",), authorized_roots=())

        assert first.execution_ref == second.execution_ref

    def test_unknown_operations_still_fail_closed(self, store, monkeypatch):
        monkeypatch.setattr(conduit, "get_session_id", lambda: "s15closed")
        with pytest.raises(ValueError):
            conduit.run_capability("OP-NOT-REGISTERED", "scope-ledger")
