"""P17-01 — framework-aware, evidence-traceable compliance posture (TRUTH-7).

Each test names the acceptance criterion it proves. The two acceptance
boundaries that shaped the implementation are asserted explicitly:

- an ``observed`` authority alone does NOT imply a control was tested;
- framework scope is a DECLARED control inventory, and gap rows are only ever
  produced against that inventory, never against an invented catalogue.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from aegis.fabric import truth_ledger as tl
from aegis.fabric.execution import (
    AttemptState,
    FinishedEventDoor,
    build_finished_payload,
)
from aegis.fabric.records import (
    CLASS_COVERAGE_FACT,
    CLASS_POLICY_FACT,
    CLASS_TARGET_OBSERVATION,
    CrossSessionError,
    KIND_CANCELLED,
    KIND_COULD_NOT_TEST,
    KIND_DENIED,
    KIND_NOT_APPLICABLE,
    KIND_POSITIVE,
    KIND_PROVIDER_UNAVAILABLE,
    KIND_UNSUPPORTED,
    KIND_UNTESTED,
    MODE_AUTHORITATIVE_FABRIC,
    MODE_DUAL_RUN_DIAGNOSTIC,
    MODE_SHADOW_PLAN,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
)
from aegis.fabric.types import (
    EXTENT_FULL,
    KIND_RELEVANT_OUT_OF_SCOPE,
    STATE_COMPLETED,
    STATE_POLICY_CHECKING,
    STATE_READY,
    STATE_RUNNING,
    STATE_STARTING,
)

ISO = "iso27001"
SOC2 = "soc2"
SESSION = "session-1"


class Runtime:
    """A REAL session-bound runtime: store + attempt state machine + finished event.

    The positive case must be earned through the actual runtime path, so this
    harness commits records to a real ``RecordStore``, drives a real
    ``AttemptState`` to a terminal state, and delivers a real
    ``fabric.execution.finished`` payload through a real ``FinishedEventDoor``.
    Nothing here is a hand-made object handed straight to the resolver.
    """

    def __init__(self, session_ref: str = SESSION) -> None:
        self.session_ref = session_ref
        self.store = RecordStore(session_ref=session_ref)
        self.door = FinishedEventDoor()
        self.attempt_id = "attempt-1"
        self.attempt = AttemptState(self.attempt_id)
        # Drive the real admission path: QUEUED -> POLICY_CHECKING -> READY ->
        # STARTING -> RUNNING. AttemptState rejects any unlisted transition, so
        # the positive case cannot skip steps.
        for state in (
            STATE_POLICY_CHECKING, STATE_READY, STATE_STARTING, STATE_RUNNING
        ):
            self.attempt.transition(state)

    def _derive_id(
        self,
        *,
        record_class: str,
        record_kind: str,
        session_ref: str,
        execution_ref: str,
        execution_attempt_id: str,
        local_key: str,
    ) -> str:
        return derive_observation_id(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            record_class=record_class,
            record_kind=record_kind,
            producer_id="PROV-1",
            producer_version="1.0",
            local_record_key=local_key,
        )

    def make_record(
        self,
        *,
        local_key: str = "k1",
        tested_control_key: Optional[str] = f"{ISO}:A.8.28",
        record_class: str = CLASS_TARGET_OBSERVATION,
        record_kind: str = KIND_POSITIVE,
        execution_mode: str = MODE_AUTHORITATIVE_FABRIC,
        session_ref: Optional[str] = None,
        execution_attempt_id: Optional[str] = None,
        execution_ref: str = "exec-1",
        truth_authority_ceiling: Optional[str] = None,
    ) -> ObservationRecord:
        """Build a valid envelope-conformant record. NOT committed to the store."""
        payload = {}
        if tested_control_key is not None:
            payload[tl.TESTED_CONTROL_PAYLOAD_KEY] = tested_control_key
            # A control relationship without a stated scope cannot establish
            # testing at all, so the harness declares one alongside the key. This
            # mirrors what an engine does via control_relevance: the key and the
            # disclosure that bounds it are committed together.
            payload[tl.TESTED_CONTROL_SCOPE_PAYLOAD_KEY] = (
                f"SYNTHETIC SCOPE: the test exercised {tested_control_key}."
            )
        session = session_ref or self.session_ref
        attempt = (
            self.attempt_id
            if execution_attempt_id is None
            else execution_attempt_id
        )
        observation_id = self._derive_id(
            record_class=record_class,
            record_kind=record_kind,
            session_ref=session,
            execution_ref=execution_ref,
            execution_attempt_id=attempt,
            local_key=local_key,
        )
        common = dict(
            record_class=record_class,
            record_kind=record_kind,
            observed_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
            execution_mode=execution_mode,
            capability_id="CAP-TRUTH-STATE",
            operation_id="OP-TRUTH-STATE",
            execution_ref=execution_ref,
            execution_attempt_id=attempt,
            session_ref=session,
            commitment="DURABLE",
            semantic_payload=payload,
            truth_authority_ceiling=truth_authority_ceiling,
        )
        if record_class == CLASS_TARGET_OBSERVATION:
            common.update(
                provider_id="PROV-1",
                adapter_id="ADP-1",
                provider_version="1.0",
                adapter_version="2.0",
                normalizer_schema_version="1.0",
                evidence_refs=("evid:x:ev:1",),
                target_refs=("tgt-1",),
            )
        return ObservationRecord(observation_id=observation_id, **common)

    def commit(self, record: ObservationRecord) -> str:
        self.store.put(record)
        return record.observation_id

    def finish(
        self,
        records: tuple[ObservationRecord, ...],
        *,
        terminal_state: str = STATE_COMPLETED,
        record_refs: Optional[tuple[str, ...]] = None,
        execution_mode: str = MODE_AUTHORITATIVE_FABRIC,
        execution_ref: str = "exec-1",
    ) -> None:
        """Drive the attempt to terminal and emit its finished event."""
        self.attempt.transition(terminal_state)
        self.attempt.mark_finished_emitted()
        payload = build_finished_payload(
            execution_attempt_id=self.attempt_id,
            execution_ref=execution_ref,
            execution_mode=execution_mode,
            terminal_state=terminal_state,
            completion_extent=EXTENT_FULL,
            records=tuple(
                (r.observation_id, r.record_class, r.record_kind)
                for r in records
            ),
        )
        if record_refs is not None:
            # Emulate a finished event whose committed refs exclude a record.
            payload = type(payload)(
                execution_attempt_id=payload.execution_attempt_id,
                execution_ref=payload.execution_ref,
                execution_mode=payload.execution_mode,
                terminal_state=payload.terminal_state,
                completion_extent=payload.completion_extent,
                record_count=payload.record_count,
                record_class_counts=payload.record_class_counts,
                record_kind_counts=payload.record_kind_counts,
                target_observation_count=payload.target_observation_count,
                record_refs=record_refs,
            )
        self.door.deliver(payload)


def _fabricated_record(
    record_id: str = "fabricated-1",
    *,
    tested_control_key: Optional[str] = f"{ISO}:A.8.28",
) -> ObservationRecord:
    """A PERFECT-LOOKING record that was never committed to any store.

    Correct class, kind, mode, execution refs, and a valid framework-qualified
    control payload. It still must not promote anything, because provenance is
    established by the store and the finished event, not by an object's fields.
    """
    return ObservationRecord(
        observation_id=record_id,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime(2026, 1, 1, tzinfo=timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id="CAP-TRUTH-STATE",
        operation_id="OP-TRUTH-STATE",
        execution_ref="exec-1",
        execution_attempt_id="attempt-1",
        session_ref=SESSION,
        commitment="DURABLE",
        provider_id="PROV-1",
        adapter_id="ADP-1",
        provider_version="1.0",
        adapter_version="2.0",
        normalizer_schema_version="1.0",
        evidence_refs=("evid:x:ev:1",),
        target_refs=("tgt-1",),
        semantic_payload={tl.TESTED_CONTROL_PAYLOAD_KEY: tested_control_key},
    )


# ---------------------------------------------------------------------------
# AC-01 — reuse, do not fork
# ---------------------------------------------------------------------------


def test_ac01_compliance_view_is_still_the_only_computation():
    """The Phase-05 entry point remains; no parallel second view function."""
    assert callable(tl.compliance_view)
    # No P17 replacement function was introduced alongside the original name.
    view_functions = [
        name for name in dir(tl)
        if name.endswith("_view") and callable(getattr(tl, name))
    ]
    assert view_functions == ["compliance_view"]


def test_ac01_view_is_never_persisted(tmp_path):
    result = tl.compliance_view({"A.8.28": ["r1"]}, {"r1": "observed"})
    assert isinstance(result, tl.ComplianceViewResult)
    assert not list(tmp_path.iterdir())


# ---------------------------------------------------------------------------
# AC-02 — framework identity
# ---------------------------------------------------------------------------


def test_ac02_rows_carry_framework():
    result = tl.compliance_view(
        {"A.8.28": ["r1"], "CC7.1": ["r1"]},
        {"r1": "observed"},
        framework_of_control={"A.8.28": ISO, "CC7.1": SOC2},
    )
    pairs = {(r.framework, r.control_id) for r in result.rows}
    assert pairs == {(ISO, "A.8.28"), (SOC2, "CC7.1")}
    assert result.frameworks == (ISO, SOC2)


def test_ac02_same_control_under_two_frameworks_never_merges():
    """A control id mapped under two frameworks is two rows, not one."""
    result = tl.compliance_view(
        {"A.8.28": ["r1"]},
        {"r1": "observed"},
        framework_of_control={"A.8.28": ISO},
        control_inventory={SOC2: ["A.8.28"]},
    )
    # The inventory declares A.8.28 in scope for SOC2 with no mapping, so the
    # control appears once per framework and never as a single merged row.
    keys = sorted(r.control_key for r in result.rows)
    assert keys == [f"{ISO}:A.8.28", f"{SOC2}:A.8.28"]


def test_ac02_framework_grouping_is_deterministic():
    args = (
        {"B.1": ["r1"], "A.8.28": ["r1"]},
        {"r1": "observed"},
    )
    kwargs = {"framework_of_control": {"B.1": SOC2, "A.8.28": ISO}}
    first = tl.compliance_view(*args, **kwargs)
    second = tl.compliance_view(*args, **kwargs)
    assert first == second
    assert [p.framework for p in first.posture] == [ISO, SOC2]


# ---------------------------------------------------------------------------
# AC-03 - tested-vs-claimed labels (THE FIRST ACCEPTANCE BOUNDARY)
#
# Provenance, not object fields. Two things must both hold for TESTED:
#   1. the record is resolved out of the SESSION-BOUND store and was committed
#      by an execution attempt that genuinely finished; and
#   2. the record names the FRAMEWORK-QUALIFIED control being assessed.
# ---------------------------------------------------------------------------


def test_ac03_observed_authority_alone_does_not_imply_tested():
    """Boundary: OBSERVED status is NOT sufficient to label a control TESTED."""
    result = tl.compliance_view({"A.8.28": ["r1"]}, {"r1": "observed"})
    row = result.rows[0]
    assert row.status == tl.COMPLIANCE_STATUS_OBSERVED
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTING_UNESTABLISHED
    assert "testing_not_established" in row.limitations
    assert row.testing_evidence_record_ids == ()


def test_ac03_no_candidates_is_unestablished_not_tested():
    result = tl.compliance_view({"A.8.28": ["r1"]}, {"r1": "observed"})
    row = result.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTING_UNESTABLISHED
    assert row.testing_evidence_record_ids == ()
    # The mapped record is not in any store, so it cannot be evidence.
    assert row.testing_reasons == (tl.TESTING_REASON_ABSENT_RECORD,)
    empty = tl.resolve_testing_evidence(f"{ISO}:A.8.28", (), None, None)
    assert empty.label == tl.COMPLIANCE_LABEL_TESTING_UNESTABLISHED
    assert empty.rejected == ()


def test_ac03_bare_true_claim_is_claimed_not_tested():
    """A caller boolean cannot establish that a test ran."""
    result = tl.compliance_view(
        {"A.8.28": ["r1"]},
        {"r1": "observed"},
        framework_of_control={"A.8.28": ISO},
        testing_claims={f"{ISO}:A.8.28": ["r1"]},
    )
    row = result.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTING_CLAIMED
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert row.testing_evidence_record_ids == ()
    assert row.claimed_record_ids == ("r1",)


def test_ac03_claim_under_the_wrong_framework_key_is_not_a_claim():
    """Claims are framework-qualified; a bare control-id key does not apply."""
    result = tl.compliance_view(
        {"A.8.28": ["r1"]},
        {"r1": "observed"},
        framework_of_control={"A.8.28": SOC2},
        testing_claims={f"{ISO}:A.8.28": ["r1"]},
    )
    row = result.rows[0]
    assert row.control_key == f"{SOC2}:A.8.28"
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTING_UNESTABLISHED
    assert row.claimed_record_ids == ()


def test_ac03_absent_record_cannot_promote_a_claim():
    runtime = Runtime()
    result = tl.compliance_view(
        {"A.8.28": ["ghost"]},
        {"ghost": "observed"},
        framework_of_control={"A.8.28": ISO},
        testing_claims={f"{ISO}:A.8.28": ["ghost"]},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTING_CLAIMED
    assert row.testing_evidence_record_ids == ()
    assert tl.TESTING_REASON_ABSENT_RECORD in row.testing_reasons


# --- the genuine runtime positive case ------------------------------------


def test_ac03_genuine_runtime_evidence_yields_tested():
    """The positive case is earned through the real runtime path.

    A record is committed to a session-bound store, the attempt is driven to
    COMPLETED, and the finished event is delivered through the real door.
    """
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:A.8.28")
    rid = runtime.commit(record)
    runtime.finish((record,))
    assert runtime.store.is_integrity_verified()
    assert runtime.door.emitted_for(runtime.attempt_id)

    result = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.testing_evidence_record_ids == (rid,)
    assert row.testing_reasons == ()


def test_ac03_run_truth_ledger_resolves_from_its_own_store():
    """End-to-end: the real store the ledger runs against is the evidence path."""
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:A.8.28")
    rid = runtime.commit(record)
    runtime.finish((record,))

    outcome = tl.run_truth_ledger(
        [record],
        runtime.session_ref,
        "exec-1",
        runtime.attempt_id,
        runtime.store,
        control_map={"A.8.28": [rid]},
        framework_of_control={"A.8.28": ISO},
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = next(r for r in outcome.compliance_view_result.rows if r.control_id == "A.8.28")
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.testing_evidence_record_ids == (rid,)


def test_ac03_run_truth_ledger_without_attempt_commits_cannot_promote():
    """Omitting the door from the ledger cannot promote anything."""
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:A.8.28")
    rid = runtime.commit(record)
    runtime.finish((record,))

    outcome = tl.run_truth_ledger(
        [record],
        runtime.session_ref,
        "exec-1",
        runtime.attempt_id,
        runtime.store,
        control_map={"A.8.28": [rid]},
        framework_of_control={"A.8.28": ISO},
        attempt_commits=None,
    )
    row = next(r for r in outcome.compliance_view_result.rows if r.control_id == "A.8.28")
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_ATTEMPT_NOT_FINISHED in row.testing_reasons


# --- provenance: fabricated objects cannot promote -------------------------


def test_ac03_fabricated_object_cannot_promote():
    """A perfect-looking record absent from the store is not evidence.

    Correct class, kind, truth-eligible mode, non-empty execution refs, and a
    valid framework-qualified control key. Naming it `trusted` established
    nothing, and neither does looking right.
    """
    result = tl.compliance_view(
        {"A.8.28": ["fabricated-1"]},
        {"fabricated-1": "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=RecordStore(session_ref=SESSION),
        attempt_commits=tl.attempt_commits_from_door(FinishedEventDoor()),
    )
    row = result.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert row.testing_evidence_record_ids == ()
    assert tl.TESTING_REASON_ABSENT_RECORD in row.testing_reasons


def test_ac03_no_parameter_accepts_caller_supplied_records():
    """Structural guard: there is no way to hand the resolver record objects."""
    import inspect

    for fn in (tl.resolve_testing_evidence, tl.compliance_view,
               tl.run_truth_ledger):
        params = set(inspect.signature(fn).parameters)
        assert "trusted_test_records" not in params, fn.__name__
    view_params = set(inspect.signature(tl.compliance_view).parameters)
    assert {"record_store", "attempt_commits"} <= view_params


def test_ac03_record_in_store_but_attempt_never_finished_cannot_promote():
    """Committed, but the execution never reached a terminal state."""
    runtime = Runtime()
    record = runtime.make_record()
    rid = runtime.commit(record)
    # No runtime.finish(): no finished event was ever delivered.
    assert not runtime.door.emitted_for(runtime.attempt_id)

    result = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_ATTEMPT_NOT_FINISHED in row.testing_reasons


def test_ac03_no_attempt_commits_supplied_cannot_promote():
    """Omitting the door entirely cannot promote anything."""
    runtime = Runtime()
    record = runtime.make_record()
    rid = runtime.commit(record)
    runtime.finish((record,))
    result = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=None,
    )
    row = result.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_ATTEMPT_NOT_FINISHED in row.testing_reasons


def test_ac03_record_absent_from_finished_event_refs_cannot_promote():
    """The finished event must have actually committed this record."""
    runtime = Runtime()
    other = runtime.make_record(local_key="other", tested_control_key=None)
    target = runtime.make_record(local_key="target")
    runtime.commit(other)
    runtime.commit(target)
    # The event commits `other` only.
    runtime.finish((other,), record_refs=(other.observation_id,))

    result = tl.compliance_view(
        {"A.8.28": [target.observation_id]},
        {target.observation_id: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_RECORD_NOT_COMMITTED in row.testing_reasons


def test_ac03_execution_identity_mismatch_cannot_promote():
    """A record cannot borrow another attempt's execution identity."""
    runtime = Runtime()
    record = runtime.make_record()
    rid = runtime.commit(record)
    # The finished event reports a different execution_ref than the record has.
    runtime.finish((record,), execution_ref="exec-OTHER")

    result = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_EXECUTION_MISMATCH in row.testing_reasons


def test_ac03_foreign_session_record_cannot_promote():
    """A record from another session cannot credit this session's controls."""
    runtime = Runtime()
    record = runtime.make_record()
    rid = runtime.commit(record)
    runtime.finish((record,))

    # A second, independent store for a different session. The record is
    # genuinely committed in `runtime`, and genuinely finished, but it is not in
    # THIS session's store.
    other = Runtime(session_ref="session-OTHER")
    result = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=other.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert row.testing_evidence_record_ids == ()


def test_ac03_cross_session_put_is_rejected_by_the_store():
    """The store itself refuses a record from another session."""
    runtime = Runtime()
    record = runtime.make_record()
    other = Runtime(session_ref="session-OTHER")
    try:
        other.store.put(record)
    except CrossSessionError:
        pass
    else:
        raise AssertionError("store accepted a cross-session record")


def test_ac03_foreign_session_record_in_the_store_is_rejected():
    """A foreign-session record already inside a store is caught on read.

    ``put`` refuses to COMMIT such a record, so this state is only reachable by
    tampering with the store's internals or by a corrupted load. The read path
    still has to reject it rather than trust the store blindly.
    """
    runtime = Runtime()
    record = runtime.make_record()
    rid = runtime.commit(record)
    runtime.finish((record,))
    assert runtime.store.get(rid) is not None

    # Simulate a store whose contents were tampered with post-commit.
    foreign = runtime.make_record(local_key="foreign", session_ref="session-OTHER")
    runtime.store._records[rid] = foreign

    result = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_FOREIGN_SESSION in row.testing_reasons


def test_ac03_record_with_empty_execution_binding_cannot_promote():
    """A committed record with no execution binding cannot promote.

    The envelope and the store both ACCEPT a record with an empty
    ``execution_ref``/``execution_attempt_id``, so this state is genuinely
    reachable through the public API rather than only by tampering.
    """
    for field in ("execution_ref", "execution_attempt_id"):
        runtime = Runtime()
        record = runtime.make_record(local_key=f"k-{field}", **{field: ""})
        rid = runtime.commit(record)
        assert runtime.store.get(rid) is not None
        runtime.finish((record,))
        result = tl.compliance_view(
            {"A.8.28": [rid]},
            {rid: "observed"},
            framework_of_control={"A.8.28": ISO},
            record_store=runtime.store,
            attempt_commits=tl.attempt_commits_from_door(runtime.door),
        )
        row = result.rows[0]
        assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED, field
        assert tl.TESTING_REASON_UNBOUND_ATTEMPT in row.testing_reasons, field


def test_ac03_tampered_payload_cannot_promote():
    """A record whose payload changed after commit fails digest verification."""
    runtime = Runtime()
    record = runtime.make_record()
    rid = runtime.commit(record)
    runtime.finish((record,))
    assert runtime.store.is_integrity_verified()

    # Tamper: rewrite the committed payload to name a different control while
    # keeping the same observation id.
    tampered = ObservationRecord(
        **{**record.__dict__,
           "semantic_payload": {tl.TESTED_CONTROL_PAYLOAD_KEY: f"{SOC2}:A.8.28"}}
    )
    runtime.store._records[tampered.observation_id] = tampered
    assert not runtime.store.is_integrity_verified()

    result = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_STORE_INTEGRITY in row.testing_reasons


# --- framework-qualified relevance ----------------------------------------


def test_ac03_same_named_control_cannot_borrow_across_frameworks():
    """iso27001 evidence must not credit the identically-named soc2 control."""
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:A.8.28")
    rid = runtime.commit(record)
    runtime.finish((record,))

    result = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": SOC2},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.control_key == f"{SOC2}:A.8.28"
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_NO_CONTROL_RELATION in row.testing_reasons
    assert row.testing_evidence_record_ids == ()


def test_ac03_same_record_id_under_two_frameworks_only_credits_its_own():
    """One record, mapped under both frameworks: exactly one row is TESTED."""
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:A.8.28")
    rid = runtime.commit(record)
    runtime.finish((record,))

    result = tl.compliance_view(
        {f"{ISO}:A.8.28": [rid], f"{SOC2}:A.8.28": [rid]},
        {rid: "observed"},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    by_key = {r.control_key: r for r in result.rows}
    assert by_key[f"{ISO}:A.8.28"].tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert by_key[f"{SOC2}:A.8.28"].tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert by_key[f"{SOC2}:A.8.28"].testing_evidence_record_ids == ()


def test_ac03_bare_control_id_payload_cannot_credit_any_framework():
    """A record naming only "A.8.28" cannot be attributed to a framework."""
    runtime = Runtime()
    record = runtime.make_record(tested_control_key="A.8.28")
    rid = runtime.commit(record)
    runtime.finish((record,))

    for framework in (ISO, SOC2):
        result = tl.compliance_view(
            {"A.8.28": [rid]},
            {rid: "observed"},
            framework_of_control={"A.8.28": framework},
            record_store=runtime.store,
            attempt_commits=tl.attempt_commits_from_door(runtime.door),
        )
        row = result.rows[0]
        assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED, framework
        assert tl.TESTING_REASON_NO_CONTROL_RELATION in row.testing_reasons


def test_ac03_record_without_control_payload_cannot_promote():
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=None)
    rid = runtime.commit(record)
    runtime.finish((record,))
    result = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_NO_CONTROL_RELATION in row.testing_reasons


# --- record-shape guards, still enforced on resolved records --------------


def test_ac03_non_testing_record_kind_cannot_promote():
    """No non-testing kind can promote, using envelope-legal class/kind pairs.

    The envelope binds the non-testing kinds to COVERAGE_FACT / POLICY_FACT, so
    for most of them the class check is what actually fires. NOT_APPLICABLE is
    the one kind that is both a TARGET_OBSERVATION and non-testing, so it is the
    case the kind guard alone must catch. Both are asserted, rather than
    pretending the kind guard is doing the work the envelope already did.
    """
    cases = [
        (CLASS_COVERAGE_FACT, KIND_UNTESTED,
         tl.TESTING_REASON_NOT_TARGET_OBSERVATION),
        (CLASS_COVERAGE_FACT, KIND_COULD_NOT_TEST,
         tl.TESTING_REASON_NOT_TARGET_OBSERVATION),
        (CLASS_COVERAGE_FACT, KIND_PROVIDER_UNAVAILABLE,
         tl.TESTING_REASON_NOT_TARGET_OBSERVATION),
        (CLASS_COVERAGE_FACT, KIND_UNSUPPORTED,
         tl.TESTING_REASON_NOT_TARGET_OBSERVATION),
        (CLASS_COVERAGE_FACT, KIND_CANCELLED,
         tl.TESTING_REASON_NOT_TARGET_OBSERVATION),
        (CLASS_POLICY_FACT, KIND_DENIED,
         tl.TESTING_REASON_NOT_TARGET_OBSERVATION),
        (CLASS_TARGET_OBSERVATION, KIND_NOT_APPLICABLE,
         tl.TESTING_REASON_NON_TESTING_KIND),
    ]
    for record_class, kind, expected_reason in cases:
        runtime = Runtime()
        record = runtime.make_record(
            local_key=f"k-{record_class}-{kind}",
            record_class=record_class,
            record_kind=kind,
        )
        rid = runtime.commit(record)
        runtime.finish((record,))
        result = tl.compliance_view(
            {"A.8.28": [rid]},
            {rid: "observed"},
            framework_of_control={"A.8.28": ISO},
            record_store=runtime.store,
            attempt_commits=tl.attempt_commits_from_door(runtime.door),
        )
        row = result.rows[0]
        assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED, (record_class, kind)
        assert expected_reason in row.testing_reasons, (record_class, kind)


def test_ac03_non_target_observation_record_cannot_promote():
    """A policy fact is not a test result even with a non-non-testing kind.

    ``KIND_RELEVANT_OUT_OF_SCOPE`` is deliberately chosen: it is a POLICY_FACT
    kind that is NOT in _NON_TESTING_RECORD_KINDS, so the record-class check is
    the only thing that can reject it. A result-bearing kind is not available
    here because the envelope binds every such kind to TARGET_OBSERVATION.
    """
    for record_class, kind in (
        (CLASS_POLICY_FACT, KIND_RELEVANT_OUT_OF_SCOPE),
        (CLASS_COVERAGE_FACT, KIND_CANCELLED),
    ):
        runtime = Runtime()
        record = runtime.make_record(
            local_key=f"k-{record_class}-{kind}",
            record_class=record_class,
            record_kind=kind,
        )
        rid = runtime.commit(record)
        runtime.finish((record,))
        result = tl.compliance_view(
            {"A.8.28": [rid]},
            {rid: "observed"},
            framework_of_control={"A.8.28": ISO},
            record_store=runtime.store,
            attempt_commits=tl.attempt_commits_from_door(runtime.door),
        )
        row = result.rows[0]
        assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED, (record_class, kind)
        assert tl.TESTING_REASON_NOT_TARGET_OBSERVATION in row.testing_reasons


def test_ac03_shadow_mode_record_cannot_promote():
    """A shadow or dual-run record is not truth-eligible evidence."""
    for mode in (MODE_SHADOW_PLAN, MODE_DUAL_RUN_DIAGNOSTIC):
        runtime = Runtime()
        record = runtime.make_record(local_key=f"k-{mode}", execution_mode=mode)
        rid = runtime.commit(record)
        runtime.finish((record,), execution_mode=mode)
        result = tl.compliance_view(
            {"A.8.28": [rid]},
            {rid: "observed"},
            framework_of_control={"A.8.28": ISO},
            record_store=runtime.store,
            attempt_commits=tl.attempt_commits_from_door(runtime.door),
        )
        row = result.rows[0]
        assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED, mode
        assert tl.TESTING_REASON_SHADOW_MODE in row.testing_reasons


def test_ac03_relevant_evidence_still_yields_tested_after_rejections():
    """A control keeps TESTED when one valid record sits alongside rejects."""
    runtime = Runtime()
    good = runtime.make_record(local_key="good")
    bad_kind = runtime.make_record(
        local_key="badkind",
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_UNTESTED,
    )
    good_id = runtime.commit(good)
    runtime.commit(bad_kind)
    runtime.finish((good, bad_kind))

    result = tl.compliance_view(
        {"A.8.28": [good_id, bad_kind.observation_id]},
        {good_id: "observed", bad_kind.observation_id: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.testing_evidence_record_ids == (good_id,)
    assert tl.TESTING_REASON_NOT_TARGET_OBSERVATION in row.testing_reasons


# --- claims and labels ----------------------------------------------------


def test_ac03_claim_for_an_unmapped_record_is_still_evaluated():
    """A claimed id outside the mapped set must not vanish."""
    result = tl.compliance_view(
        {"A.8.28": []},
        {},
        framework_of_control={"A.8.28": ISO},
        control_inventory={ISO: ["A.8.28"]},
        testing_claims={f"{ISO}:A.8.28": ["claimed-only"]},
    )
    row = result.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTING_CLAIMED
    assert row.testing_evidence_record_ids == ()
    assert tl.TESTING_REASON_ABSENT_RECORD in row.testing_reasons
    assert row.claimed_record_ids == ("claimed-only",)


def test_ac03_claim_outside_mapped_ids_is_not_credited():
    runtime = Runtime()
    good = runtime.make_record()
    rid = runtime.commit(good)
    runtime.finish((good,))
    result = tl.compliance_view(
        {"A.8.28": [rid]},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
        testing_claims={f"{ISO}:A.8.28": ["some-other-record"]},
    )
    row = result.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.testing_evidence_record_ids == (rid,)
    assert tl.TESTING_REASON_ABSENT_RECORD in row.testing_reasons


def test_ac03_derived_and_hypothesis_never_labelled_tested_without_evidence():
    for authority in ("derived", "hypothesis"):
        result = tl.compliance_view({"C.1": ["r1"]}, {"r1": authority})
        assert result.rows[0].tested_label == (
            tl.COMPLIANCE_LABEL_TESTING_UNESTABLISHED
        )


def test_ac03_observed_authority_plus_valid_record_is_tested():
    """Authority stays independent: observed + genuine evidence -> TESTED."""
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:C.1")
    rid = runtime.commit(record)
    runtime.finish((record,))
    result = tl.compliance_view(
        {"C.1": [rid]},
        {rid: "observed"},
        framework_of_control={"C.1": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.status == tl.COMPLIANCE_STATUS_OBSERVED
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED


def test_ac03_tested_is_not_a_compliance_verdict():
    """TESTED still carries the authority-limited status, never 'compliant'."""
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:C.1")
    rid = runtime.commit(record)
    runtime.finish((record,))
    result = tl.compliance_view(
        {"C.1": [rid]},
        {rid: "hypothesis"},
        framework_of_control={"C.1": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.status == tl.COMPLIANCE_STATUS_HYPOTHESIS
    assert not hasattr(tl, "COMPLIANCE_LABEL_COMPLIANT")


def test_ac03_three_labels_only():
    labels = {
        tl.COMPLIANCE_LABEL_TESTED,
        tl.COMPLIANCE_LABEL_TESTING_CLAIMED,
        tl.COMPLIANCE_LABEL_TESTING_UNESTABLISHED,
    }
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:C.1")
    rid = runtime.commit(record)
    runtime.finish((record,))
    for kwargs in (
        {},
        {"testing_claims": {f"{ISO}:C.1": ["r1"]}},
        {"record_store": runtime.store,
         "attempt_commits": tl.attempt_commits_from_door(runtime.door)},
    ):
        result = tl.compliance_view(
            {"C.1": [rid, "r1"]},
            {rid: "observed", "r1": "observed"},
            framework_of_control={"C.1": ISO},
            **kwargs,
        )
        assert result.rows[0].tested_label in labels


def test_ac03_control_key_without_a_declared_scope_cannot_promote():
    """A relevant-looking record is not enough: the scope must be declared too.

    ``TESTED`` is readable as "the control was tested", and most operations can only
    ever support the narrower "bears on this control's subject matter". Leaving the
    scope undeclared would let the label make that leap on its own, so the check is
    fail-closed at the point testing is established rather than left to consumers to
    remember.
    """
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:C.1")
    # Strip the disclosure the harness normally commits alongside the key.
    unscoped = ObservationRecord(
        **{**record.__dict__, "semantic_payload": {
            tl.TESTED_CONTROL_PAYLOAD_KEY: f"{ISO}:C.1"}}
    )
    rid = runtime.commit(unscoped)
    runtime.finish((unscoped,))

    result = tl.compliance_view(
        {"C.1": [rid]},
        {rid: "observed"},
        framework_of_control={"C.1": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_NO_SCOPE_DISCLOSURE in row.testing_reasons
    assert row.testing_evidence_record_ids == ()
    assert row.tested_scope is None


def test_ac03_empty_or_blank_scope_is_treated_as_no_scope():
    """Whitespace is not a disclosure."""
    for blank in ("", "   "):
        runtime = Runtime()
        record = runtime.make_record(tested_control_key=f"{ISO}:C.1")
        unscoped = ObservationRecord(
            **{**record.__dict__, "semantic_payload": {
                tl.TESTED_CONTROL_PAYLOAD_KEY: f"{ISO}:C.1",
                tl.TESTED_CONTROL_SCOPE_PAYLOAD_KEY: blank,
            }}
        )
        rid = runtime.commit(unscoped)
        runtime.finish((unscoped,))
        result = tl.compliance_view(
            {"C.1": [rid]},
            {rid: "observed"},
            framework_of_control={"C.1": ISO},
            record_store=runtime.store,
            attempt_commits=tl.attempt_commits_from_door(runtime.door),
        )
        row = result.rows[0]
        assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED, repr(blank)
        assert tl.TESTING_REASON_NO_SCOPE_DISCLOSURE in row.testing_reasons, repr(blank)


def test_ac03_gap_branch_reports_the_evidence_it_actually_resolved():
    """The "no authority mapped" branch must still report its testing evidence.

    This branch fires when a caller supplies no surface authority for a row. That
    is a statement about authority, not about whether a test ran: the record
    below is committed, finished and genuinely resolves through provenance. So the
    row is ``TESTED`` and must name the record that earned it. An earlier version
    hardcoded ``testing_evidence_record_ids=()`` here, producing a row that claimed
    TESTED while listing no evidence for it -- a self-contradicting row that no
    test caught, because the application boundary always supplied authorities.

    The application path no longer reaches this branch (it derives authorities
    from the store), so it is pinned here against the pure boundary.
    """
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:C.1")
    rid = runtime.commit(record)
    runtime.finish((record,))

    result = tl.compliance_view(
        {"C.1": [rid]},
        {},  # no surface authority mapped for this row
        framework_of_control={"C.1": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.testing_evidence_record_ids == (rid,)
    # The authority gap is still recorded: TESTED here does not mean observed.
    assert row.status == tl.COMPLIANCE_STATUS_EVIDENCE_GAP
    assert "no_verified_observation" in row.limitations
    # And the label is still bounded by the record's own committed scope, so this
    # branch cannot hand out a disclosure it did not read.
    assert row.tested_scope == runtime.store.get(rid).semantic_payload[
        tl.TESTED_CONTROL_SCOPE_PAYLOAD_KEY
    ]


def test_ac03_resolve_testing_evidence_is_callable_directly():
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:C.9")
    rid = runtime.commit(record)
    runtime.finish((record,))
    resolution = tl.resolve_testing_evidence(
        f"{ISO}:C.9", [rid], runtime.store,
        tl.attempt_commits_from_door(runtime.door),
    )
    assert resolution.label == tl.COMPLIANCE_LABEL_TESTED
    assert resolution.established_record_ids == (rid,)
    assert resolution.rejected == ()


def test_ac03_resolve_records_rejection_reasons():
    runtime = Runtime()
    # Mapped but never claimed: unestablished, with the reason still recorded.
    resolution = tl.resolve_testing_evidence(
        f"{ISO}:C.9", ["nope"], runtime.store, runtime.door
    )
    assert resolution.label == tl.COMPLIANCE_LABEL_TESTING_UNESTABLISHED
    assert resolution.reasons == (tl.TESTING_REASON_ABSENT_RECORD,)

    # Claimed but unresolvable: a claim awaiting verification.
    claimed = tl.resolve_testing_evidence(
        f"{ISO}:C.9", ["nope"], runtime.store, runtime.door, claimed=("nope",)
    )
    assert claimed.label == tl.COMPLIANCE_LABEL_TESTING_CLAIMED
    assert claimed.reasons == (tl.TESTING_REASON_ABSENT_RECORD,)


def test_ac03_mapped_records_without_claims_are_unestablished_not_claimed():
    """A mapped record is not itself a claim that a test ran."""
    runtime = Runtime()
    record = runtime.make_record(
        tested_control_key=f"{ISO}:C.1",
        record_class=CLASS_COVERAGE_FACT,
        record_kind=KIND_UNTESTED,
    )
    rid = runtime.commit(record)
    runtime.finish((record,))
    result = tl.compliance_view(
        {"C.1": [rid]},
        {rid: "observed"},
        framework_of_control={"C.1": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTING_UNESTABLISHED
    assert row.claimed_record_ids == ()


# ---------------------------------------------------------------------------
# AC-04 — every Phase-05 guard preserved
# ---------------------------------------------------------------------------


def test_ac04_weakest_authority_still_wins():
    result = tl.compliance_view(
        {"C.1": ["obs", "hyp"]},
        {"obs": "observed", "hyp": "hypothesis"},
    )
    assert result.rows[0].status == tl.COMPLIANCE_STATUS_HYPOTHESIS


def test_ac04_manufactured_is_false_on_every_row():
    result = tl.compliance_view(
        {"C.1": ["r1"], "C.2": ["missing"]},
        {"r1": "observed"},
        control_inventory={ISO: ["C.2"]},
    )
    assert all(row.manufactured is False for row in result.rows)
    assert result.rows[0].manufactured is False


def test_ac04_unmapped_control_is_an_explicit_gap():
    result = tl.compliance_view(
        {"C.9": ["missing"]},
        {},
        control_inventory={ISO: ["C.9"]},
    )
    row = result.rows[0]
    assert row.status == tl.COMPLIANCE_STATUS_EVIDENCE_GAP
    assert row.is_gap is True
    assert "C.9" in result.gaps


def test_ac04_weakest_authority_with_unknown_input_degrades_not_promotes():
    """An unrecognised authority is weakened, never promoted to observed."""
    result = tl.compliance_view(
        {"C.1": ["good", "weird"]},
        {"good": "observed", "weird": "observed_v2"},
    )
    row = result.rows[0]
    assert row.status != tl.COMPLIANCE_STATUS_OBSERVED


# ---------------------------------------------------------------------------
# AC-05 — evidence traceability
# ---------------------------------------------------------------------------


def test_ac05_non_gap_row_names_its_deriving_records():
    result = tl.compliance_view({"C.1": ["r1", "r2"]}, {"r1": "derived", "r2": "observed"})
    assert result.rows[0].mapped_record_ids == ("r1", "r2")


def test_ac05_gap_row_names_records_that_failed_to_supply_authority():
    result = tl.compliance_view({"C.1": ["r1", "r2"]}, {"r1": "observed"})
    row = result.rows[0]
    # r1 supplies authority, so this row is not a gap; the failing id is visible.
    assert row.mapped_record_ids == ("r1", "r2")
    assert row.is_gap is False

    gap_only = tl.compliance_view({"C.1": ["r3"]}, {})
    assert gap_only.rows[0].mapped_record_ids == ("r3",)
    assert gap_only.rows[0].is_gap is True


# ---------------------------------------------------------------------------
# AC-06 — machine-checkable limitations
# ---------------------------------------------------------------------------


def test_ac06_limitations_are_structured_and_countable():
    result = tl.compliance_view({"C.1": ["r1"]}, {"r1": "observed"})
    limitations = result.rows[0].limitations
    assert isinstance(limitations, tuple)
    assert all(isinstance(item, str) for item in limitations)
    assert "authority_weakest_source_rule_applied" in limitations


def test_ac06_gap_rows_carry_both_limitation_codes():
    result = tl.compliance_view({"C.1": ["r1"]}, {})
    assert {
        "no_verified_observation",
        "testing_not_established",
        # The mapped record exists but is not a trusted test record, so the
        # reason is reported rather than dropped.
        tl.TESTING_REASON_ABSENT_RECORD,
    } == set(result.rows[0].limitations)


# ---------------------------------------------------------------------------
# AC-07 — per-framework posture
# ---------------------------------------------------------------------------


def test_ac07_posture_counts_controls_by_status():
    result = tl.compliance_view(
        {"A.8.28": ["r1"], "CC7.1": ["r1"]},
        {"r1": "observed"},
        framework_of_control={"A.8.28": ISO, "CC7.1": SOC2},
    )
    posture = result.posture_for(ISO)
    assert posture is not None
    assert posture.status_counts == {tl.COMPLIANCE_STATUS_OBSERVED: 1}
    assert posture.gaps == ()


def test_ac07_posture_lists_gaps_and_tested_split():
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:A.8.28")
    rid = runtime.commit(record)
    runtime.finish((record,))
    result = tl.compliance_view(
        {"A.8.28": [rid], "A.8.8": []},
        {rid: "observed"},
        framework_of_control={"A.8.28": ISO, "A.8.8": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    posture = result.posture_for(ISO)
    assert posture.gaps == ("A.8.8",)
    assert posture.tested_control_ids == ("A.8.28",)
    assert posture.testing_unestablished_control_ids == ("A.8.8",)


def test_ac07_posture_tested_split_respects_claims():
    """A claimed-but-unverified control counts as unestablished, not tested."""
    result = tl.compliance_view(
        {"A.8.28": ["r1"]},
        {"r1": "observed"},
        framework_of_control={"A.8.28": ISO},
        testing_claims={"A.8.28": ["r1"]},
    )
    posture = result.posture_for(ISO)
    assert posture.tested_control_ids == ()
    assert posture.testing_unestablished_control_ids == ("A.8.28",)


def test_ac07_posture_has_no_aggregate_score_or_percentage():
    result = tl.compliance_view(
        {"A.8.28": ["r1"]},
        {"r1": "observed"},
        framework_of_control={"A.8.28": ISO},
    )
    posture = result.posture_for(ISO)
    fields = set(type(posture).__dataclass_fields__)
    forbidden = {
        "score", "percentage", "percent", "grade", "rating",
        "compliance_percentage", "overall_score",
    }
    assert not (fields & forbidden)


def test_ac07_posture_for_unknown_framework_is_none():
    result = tl.compliance_view({"C.1": ["r1"]}, {"r1": "observed"})
    assert result.posture_for("nope") is None


# ---------------------------------------------------------------------------
# AC-08 — fail closed on unknown authority
# ---------------------------------------------------------------------------


def test_ac08_unknown_authority_does_not_raise():
    """Previously KeyError: 'observed_v2'. Now a labelled weak state."""
    result = tl.compliance_view({"C.1": ["r1"]}, {"r1": "observed_v2"})
    assert result.rows[0].status == tl.COMPLIANCE_STATUS_HYPOTHESIS


def test_ac08_unknown_authority_is_labelled_as_a_limitation():
    result = tl.compliance_view({"C.1": ["r1"]}, {"r1": "observed_v2"})
    assert tl.UNKNOWN_AUTHORITY_LABEL in result.rows[0].limitations


def test_ac08_unknown_authority_never_labels_a_control_tested():
    """An unrecognised authority stays weak even with valid testing evidence."""
    runtime = Runtime()
    record = runtime.make_record(tested_control_key=f"{ISO}:C.1")
    rid = runtime.commit(record)
    runtime.finish((record,))
    result = tl.compliance_view(
        {"C.1": [rid]},
        {rid: "observed_v2"},
        framework_of_control={"C.1": ISO},
        record_store=runtime.store,
        attempt_commits=tl.attempt_commits_from_door(runtime.door),
    )
    row = result.rows[0]
    assert row.status == tl.COMPLIANCE_STATUS_HYPOTHESIS
    assert tl.UNKNOWN_AUTHORITY_LABEL in row.limitations
    # Testing is established, but the compliance STATUS is not promoted.
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED


# ---------------------------------------------------------------------------
# AC-09 — scope record against a DECLARED inventory (THE SECOND BOUNDARY)
# ---------------------------------------------------------------------------


def test_ac09_inventory_control_with_no_mapping_becomes_a_gap():
    result = tl.compliance_view(
        {},
        {},
        framework_of_control={"A.8.8": ISO},
        control_inventory={ISO: ["A.8.28", "A.8.8"]},
    )
    assert sorted(r.control_id for r in result.rows) == ["A.8.28", "A.8.8"]
    assert sorted(result.gaps) == ["A.8.28", "A.8.8"]
    assert all(r.is_gap for r in result.rows)


def test_ac09_no_inventory_means_no_invented_framework_catalogue():
    """With no declared inventory, the view emits rows only for explicit mappings."""
    result = tl.compliance_view({"CC6.1": ["r1"]}, {"r1": "observed"})
    assert [r.control_id for r in result.rows] == ["CC6.1"]
    assert result.frameworks == ()


def test_ac09_inventory_records_what_was_in_scope():
    result = tl.compliance_view(
        {},
        {},
        framework_of_control={"A.8.28": ISO},
        control_inventory={ISO: ["A.8.28", "A.8.29"]},
    )
    assert result.posture_for(ISO).controls_in_inventory == ("A.8.28", "A.8.29")


def test_ac09_mapping_is_not_overwritten_by_inventory_metadata():
    """A control with a live mapping keeps its status; inventory adds nothing."""
    result = tl.compliance_view(
        {"A.8.28": ["r1"]},
        {"r1": "observed"},
        framework_of_control={"A.8.28": ISO},
        control_inventory={ISO: ["A.8.28"]},
    )
    assert len(result.rows) == 1
    assert result.rows[0].status == tl.COMPLIANCE_STATUS_OBSERVED
    assert result.rows[0].is_gap is False


# ---------------------------------------------------------------------------
# View-not-attestation marker carried on the result
# ---------------------------------------------------------------------------


def test_result_carries_the_view_not_attestation_marker():
    result = tl.compliance_view({"C.1": ["r1"]}, {"r1": "observed"})
    assert result.kind == tl.COMPLIANCE_VIEW_KIND
    assert result.kind == "COMPLIANCE_VIEW_NOT_ATTESTATION"


def test_result_is_never_an_attestation():
    result = tl.compliance_view({"C.1": ["r1"]}, {"r1": "observed"})
    assert result.is_attestation is False
    # The flag must not be derivable from a mutable marker: even a result whose
    # kind has been altered still reports itself as a non-attestation.
    tampered = tl.ComplianceViewResult(
        rows=result.rows, gaps=result.gaps, kind="ATTESTATION"
    )
    assert tampered.is_attestation is False


def test_gap_only_view_still_carries_the_marker():
    result = tl.compliance_view({}, {}, control_inventory={ISO: ["A.8.28"]})
    assert result.kind == tl.COMPLIANCE_VIEW_KIND
    assert result.is_attestation is False


# ---------------------------------------------------------------------------
# Legacy Phase-05 call signature preserved
# ---------------------------------------------------------------------------


def test_positional_two_argument_call_still_works():
    """The existing substrate tests call compliance_view(control_map, surface)."""
    result = tl.compliance_view({"C.1": ["r1"]}, {"r1": "observed"})
    assert result.rows[0].status == tl.COMPLIANCE_STATUS_OBSERVED
    assert result.rows[0].framework is None
    assert result.gaps == ()