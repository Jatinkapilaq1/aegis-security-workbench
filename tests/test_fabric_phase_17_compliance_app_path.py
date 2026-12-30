"""P17-01 application-boundary tests for the compliance TESTED label.

These tests exist because of a specific, admitted gap.

``truth_ledger.compliance_view`` is pure. Given a ``RecordStore`` and a set of
attempt commits it will label a control ``TESTED`` when those two are mutually
consistent — including when a caller manufactured both. That is the right
behaviour for a consistency checker and the wrong behaviour for a trust
boundary, and no amount of testing the pure function changes it: "the runtime
owns the evidence" is not a property of the arguments, it is a property of where
the arguments came from.

So the property is tested at the boundary that can enforce it,
``compliance_app.compliance_view_for_session``, which accepts a *session* and
derives both the store and the attempt history itself.

What is proven here:

* the session's own durable store and ``capability_attempts`` bag supply every
  provenance field the TESTED boundary needs, including across a reload;
* a caller-created, internally consistent store + door pair earns nothing when
  offered to the application path;
* a genuine runtime positive still reaches ``TESTED`` when the engine declares
  which control it tested; and
* two frameworks with the same control id cannot borrow each other's evidence.

What is NOT proven, and is stated in the status doc rather than implied away:
that the session object itself was not forged. That boundary belongs to the
session and transport layer, exactly as P15-02 §6.5 declined to cross it.
"""

from __future__ import annotations

import dataclasses
import inspect
from datetime import datetime, timezone

import pytest

from aegis.fabric import capability_app as conduit
from aegis.fabric import compliance_app as capp
from aegis.fabric import scope_ledger as sl
from aegis.fabric import truth_ledger as tl
from aegis.fabric.execution import FinishedEventDoor, build_finished_payload
from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
    validate_record_envelope,
)
from aegis.fabric.types import EXTENT_NONE
from aegis.observability.trace import reset_session_id, set_session_id
from aegis.web.driver import Registry

ISO = "iso27001"
SOC2 = "soc2"
CONTROL = "A.8.28"
KEY = f"{ISO}:{CONTROL}"
STUB_REF = "session:stub"

#: Reasons produced by the PROVENANCE stage. A record that trips one of these
#: failed to re-derive from committed session state, regardless of its fields.
PROVENANCE_REASONS = frozenset({
    tl.TESTING_REASON_ABSENT_RECORD,
    tl.TESTING_REASON_FOREIGN_SESSION,
    tl.TESTING_REASON_STORE_INTEGRITY,
    tl.TESTING_REASON_UNBOUND_ATTEMPT,
    tl.TESTING_REASON_ATTEMPT_NOT_FINISHED,
    tl.TESTING_REASON_RECORD_NOT_COMMITTED,
    tl.TESTING_REASON_EXECUTION_MISMATCH,
})


# ---------------------------------------------------------------------------
# Session harness: a real session and a real capability run through the conduit.
# ---------------------------------------------------------------------------


@pytest.fixture
def live(tmp_path, monkeypatch):
    """A real session whose UI hooks are attached, so bag writes land.

    ``settings.PATHS["sessions"]`` is redirected to a scratch directory so the
    durable record store the conduit writes through and the store the compliance
    boundary re-opens are the same files on a tmp dir, never the developer's real
    session data. Same isolation approach the P15 app-path tests use.
    """
    from config import settings

    pathed = dict(settings.PATHS)
    sessions = tmp_path / "sessions"
    sessions.mkdir(parents=True, exist_ok=True)
    pathed["sessions"] = sessions
    monkeypatch.setattr(settings, "PATHS", pathed)

    registry = Registry()
    sid, _reused = registry.create("scope-ledger")
    session = registry.get(sid)
    session.attach_ui()
    try:
        yield Live(session=session, registry=registry)
    finally:
        conduit._ATTEMPT_ORDINALS.clear()


@dataclasses.dataclass(frozen=True)
class Live:
    """A real session plus the registry that owns it.

    ``persist``/``reload`` must go through the OWNING registry; a fresh
    ``Registry()`` does not know the session, so reloading through one would test
    nothing.
    """

    session: object
    registry: object


@dataclasses.dataclass(frozen=True)
class Run:
    """What one real capability run produced."""

    result: object
    declared_id: str | None


def _run(live, monkeypatch, declare_control_key=None) -> Run:
    """Run the scope-guard capability through the real conduit.

    When ``declare_control_key`` is given, the engine bridge is wrapped so the
    capability additionally commits one record declaring that control — the shape
    a real testing engine would produce, since nothing in the application writes
    ``tested_control_key`` today (see the status doc).

    Everything else is genuine: the app opens its own store, commits the record
    itself, derives ``record_refs`` from the outcome, emits the finished payload,
    and writes the attempt bag entry. No store, bag or attempt is forged.
    """
    if declare_control_key is None:
        return Run(_raw_run(live.session), None)

    original = conduit._run_scope_ledger
    holder: dict[str, str] = {}

    def declaring_bridge(**kwargs):
        outcome, store, evidence = original(**kwargs)
        record = _record(
            session_ref=kwargs["session_ref"],
            execution_ref=kwargs["execution_ref"],
            execution_attempt_id=kwargs["execution_attempt_id"],
            control_key=declare_control_key,
            local_key=f"{declare_control_key}-declaration",
        )
        store.put(record)
        holder["id"] = record.observation_id
        outcome = dataclasses.replace(
            outcome,
            record_refs=(*outcome.record_refs, record.observation_id),
            record_count=outcome.record_count + 1,
        )
        return outcome, store, evidence

    monkeypatch.setattr(conduit, "_run_scope_ledger", declaring_bridge)
    try:
        return Run(_raw_run(live.session), holder["id"])
    finally:
        monkeypatch.setattr(conduit, "_run_scope_ledger", original)


def _raw_run(session):
    token = set_session_id(session.sid)
    try:
        return conduit.run_capability(
            sl.OPERATION_ID, "scope-ledger", in_scope_roots=("example.com",)
        )
    finally:
        reset_session_id(token)


def _record(*, session_ref, execution_ref, execution_attempt_id, control_key,
            local_key):
    provider_id = conduit._PROVIDER_BY_OP[sl.OPERATION_ID]
    record = ObservationRecord(
        observation_id=derive_observation_id(
            session_ref=session_ref,
            execution_ref=execution_ref,
            execution_attempt_id=execution_attempt_id,
            record_class=CLASS_TARGET_OBSERVATION,
            record_kind=KIND_POSITIVE,
            producer_id=provider_id,
            producer_version="1.0",
            local_record_key=local_key,
        ),
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime.now(timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id=conduit._CAPABILITY_BY_OP[sl.OPERATION_ID],
        operation_id=sl.OPERATION_ID,
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        session_ref=session_ref,
        provider_id=provider_id,
        adapter_id="scope-guard",
        provider_version="1.0",
        adapter_version="1.0",
        normalizer_schema_version="1.0",
        evidence_refs=("scope-ledger-evidence",),
        semantic_payload={
            tl.TESTED_CONTROL_PAYLOAD_KEY: control_key,
            # A control key without a declared scope cannot establish
            # testing, so the key and its bounding disclosure commit together.
            tl.TESTED_CONTROL_SCOPE_PAYLOAD_KEY: (
                f"SYNTHETIC SCOPE: the run examined {control_key}."
            ),
        },
    )
    validate_record_envelope(record)
    return record


def _view(live, *, record_ids, **kwargs):
    return capp.compliance_view_for_session(
        {CONTROL: list(record_ids)},
        session_ref=f"session:{live.session.sid}",
        session=live.session,
        framework_of_control={CONTROL: ISO},
        **kwargs,
    )


# ---------------------------------------------------------------------------
# 1. The session path really supplies the fields the boundary needs.
# ---------------------------------------------------------------------------


def test_app_path_resolves_provenance_for_a_real_capability_record(live, monkeypatch):
    """Provenance resolves end-to-end on the application path.

    A genuine scope-guard run commits records the app did not have to be told
    about. The claims under test are the PROVENANCE ones: the record is found in
    the session's own durable store, its digest verifies, its attempt is resolved
    from the session bag, the record is among the refs that attempt committed,
    and the execution identity matches. None of those may appear as a reason.

    Relevance may still legitimately fail — a scope/coverage fact is not a target
    observation — so only the provenance reasons are asserted absent.
    """
    run = _run(live, monkeypatch)
    assert run.result.record_refs, "the real run committed nothing to assert on"

    view = _view(live, record_ids=run.result.record_refs)
    row = view.rows[0]
    assert row.mapped_record_ids == tuple(run.result.record_refs)
    provenance_failures = PROVENANCE_REASONS.intersection(row.testing_reasons)
    assert not provenance_failures, (
        f"the session path failed to resolve provenance: {provenance_failures}"
    )
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED, (
        "a scope-guard run declares no tested control, so TESTED would be wrong"
    )


def test_app_path_attempt_history_survives_a_persisted_reload(live, monkeypatch):
    """The attempt history the boundary reads is the durable one.

    The bag entry supplying the committed refs must come from session state that
    survives ``persist()``/reload, because that is the only history that exists
    across a restart. Had this regressed to an in-process door, provenance would
    silently stop resolving after a restart.
    """
    run = _run(live, monkeypatch, declare_control_key=KEY)

    assert live.registry.persist(live.session.sid) is True
    reloaded = Registry().get(live.session.sid)
    assert reloaded is not None
    assert reloaded is not live.session, "a reloaded session must be a new instance"

    view = _view(Live(session=reloaded, registry=live.registry),
                 record_ids=[run.declared_id])
    assert view.rows[0].tested_label == tl.COMPLIANCE_LABEL_TESTED


# ---------------------------------------------------------------------------
# 2. The falsification: a caller-built consistent pair must earn nothing.
# ---------------------------------------------------------------------------


def test_caller_forged_store_and_door_cannot_promote_through_the_app_path(live):
    """The decisive test.

    Build a store and a finished-event door that are internally consistent and
    match on session, digest, attempt, refs and execution identity — i.e. exactly
    what the pure resolver demands — and confirm the application path still
    refuses, because it never looks at them.
    """
    session_ref = f"session:{live.session.sid}"
    record = _record(
        session_ref=session_ref,
        execution_ref="fabric-execution:forged",
        execution_attempt_id="fabric-attempt:forged",
        control_key=KEY,
        local_key="forged",
    )
    forged_store = RecordStore(session_ref=session_ref)
    forged_store.put(record)
    forged_id = record.observation_id
    assert forged_store.verify_integrity() == (), "the forged pair must be consistent"

    door = FinishedEventDoor()
    door.deliver(build_finished_payload(
        execution_ref=record.execution_ref,
        execution_attempt_id=record.execution_attempt_id,
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        terminal_state="COMPLETED",
        completion_extent=EXTENT_NONE,
        records=((forged_id, CLASS_TARGET_OBSERVATION, KIND_POSITIVE),),
    ))
    forged_commits = tl.attempt_commits_from_door(door)

    # The pure checker accepts the pair - it is consistent, and that is all it
    # can know. Asserted explicitly so it cannot be confused with the next part.
    pure = tl.resolve_testing_evidence(
        KEY, [forged_id], forged_store, forged_commits
    )
    assert pure.label == tl.COMPLIANCE_LABEL_TESTED, (
        "if the pure checker ever rejects this, the falsification below is vacuous"
    )

    # The application path is asked about the very same record id.
    view = _view(live, record_ids=[forged_id])
    row = view.rows[0]
    assert row.tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_ABSENT_RECORD in row.testing_reasons, (
        "the forged record must be invisible to the session's own store"
    )


def test_caller_cannot_pass_evidence_into_the_app_path_at_all():
    """The boundary exposes no parameter through which evidence can be offered.

    A signature assertion rather than a behavioural one, because the guarantee is
    structural: there is no argument to forge into, so no amount of caller
    cleverness reaches the resolver.
    """
    params = set(inspect.signature(
        capp.compliance_view_for_session).parameters)
    for forbidden in (
        "record_store", "door", "finished_attempts", "attempt_commits",
        "records", "observation_records", "trusted", "trusted_test_records",
        "surface_authorities",
    ):
        assert forbidden not in params, (
            f"the application boundary must not accept {forbidden!r}"
        )


def test_app_path_refuses_a_session_that_does_not_own_the_identity(live):
    """Assessing one session's posture under another's identity is refused."""
    with pytest.raises(capp.ComplianceSessionError):
        capp.compliance_view_for_session(
            {CONTROL: []},
            session_ref="session:some-other-session",
            session=live.session,
        )


# ---------------------------------------------------------------------------
# 3. Legitimate positive + framework isolation, through the application path.
# ---------------------------------------------------------------------------


def test_genuine_runtime_evidence_reaches_tested_through_the_app_path(live, monkeypatch):
    """The positive case, with the runtime owning every object involved."""
    run = _run(live, monkeypatch, declare_control_key=KEY)
    view = _view(live, record_ids=[run.declared_id])
    row = view.rows[0]
    assert row.tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert row.testing_evidence_record_ids == (run.declared_id,)
    assert row.testing_reasons == ()
    assert view.is_attestation is False


def test_same_control_id_under_two_frameworks_cannot_borrow_on_the_app_path(live, monkeypatch):
    """Framework isolation survives the application path.

    The declared record names ``iso27001:A.8.28``. The same control id is also
    mapped under ``soc2`` via the declared inventory, which must not inherit
    that evidence.
    """
    run = _run(live, monkeypatch, declare_control_key=KEY)

    rid = run.declared_id
    both = capp.compliance_view_for_session(
        {f"{ISO}:{CONTROL}": [rid], f"{SOC2}:{CONTROL}": [rid]},
        session_ref=f"session:{live.session.sid}",
        session=live.session,
    )
    # Rows are keyed by the qualified control, so index on control_key.
    by_key = {r.control_key: r for r in both.rows}
    assert by_key[KEY].tested_label == tl.COMPLIANCE_LABEL_TESTED
    assert by_key[KEY].testing_evidence_record_ids == (rid,)

    soc2_key = f"{SOC2}:{CONTROL}"
    assert soc2_key in by_key, "the soc2 row must exist to be refused credit"
    assert by_key[soc2_key].tested_label != tl.COMPLIANCE_LABEL_TESTED
    assert tl.TESTING_REASON_NO_CONTROL_RELATION in by_key[soc2_key].testing_reasons
    assert by_key[soc2_key].testing_evidence_record_ids == ()

    # No row may be TESTED for the wrong framework, and only the declaring
    # framework's row may carry evidence at all.
    tested = [r for r in both.rows if r.tested_label == tl.COMPLIANCE_LABEL_TESTED]
    assert len(tested) == 1, "exactly one framework may be credited"


def test_app_path_never_labels_attestation(live, monkeypatch):
    """The view-not-attestation marker travels through the boundary too."""
    run = _run(live, monkeypatch, declare_control_key=KEY)
    view = _view(live, record_ids=[run.declared_id])
    assert view.kind == tl.COMPLIANCE_VIEW_KIND
    assert view.is_attestation is False


# ---------------------------------------------------------------------------
# 4. The normalizers, including the gap they had to work around.
# ---------------------------------------------------------------------------


def test_finished_event_payload_alone_cannot_prove_which_records_were_committed():
    """Why the boundary reads the bag ENTRY, not the nested payload.

    The emitted ``fabric.execution.finished`` payload carries ``record_count``
    but not the refs. Anyone resolving provenance from the event alone therefore
    cannot prove a record was committed by that attempt. This pins the shape
    difference so a future change that adds or removes refs is caught.
    """
    entry = {
        "execution_ref": "exec-1",
        "execution_attempt_id": "att-1",
        "mode": MODE_AUTHORITATIVE_FABRIC,
        "record_refs": ["rec-1"],
        "finished_event_payload": {
            "execution_ref": "exec-1",
            "execution_attempt_id": "att-1",
            "mode": MODE_AUTHORITATIVE_FABRIC,
            "record_count": 1,
        },
    }
    commits = tl.attempt_commits_from_session_history({"att-1": entry})
    assert commits["att-1"].record_refs == ("rec-1",)

    payload_only = dict(entry["finished_event_payload"])
    assert "record_refs" not in payload_only, (
        "if the finished payload starts carrying refs, this gap is closed and "
        "the status doc should be updated"
    )
    assert tl.attempt_commits_from_session_history(
        {"att-1": {**payload_only, "record_refs": None}}
    ) == {}, "a malformed record_refs must yield no provenance, not partial"


def test_session_history_normalizer_is_fail_closed_on_malformed_entries():
    """A malformed entry yields no provenance rather than partial provenance.

    Each case carries a DISTINCT attempt id on purpose. An earlier version reused
    one id across cases, so a normalizer that wrongly admitted a malformed entry
    would overwrite a good one and the assertion could not tell the difference.
    """
    def entry(attempt_id, **overrides):
        base = {
            "execution_ref": f"exec-{attempt_id}",
            "execution_attempt_id": attempt_id,
            "mode": MODE_AUTHORITATIVE_FABRIC,
            "record_refs": [f"rec-{attempt_id}"],
        }
        base.update(overrides)
        return base

    empty = {}

    history = {
        "a-ok": entry("a-ok"),
        "b-no-mode": entry("b-no-mode", mode=""),
        "c-no-exec": entry("c-no-exec", execution_ref=""),
        "d-no-attempt": {"execution_ref": "exec-d", "mode":
                         MODE_AUTHORITATIVE_FABRIC, "record_refs": ["rec-d"]},
        "g-no-mode-at-all": empty,
        "e-refs-string": entry("e-refs-string", record_refs="rec-e"),
        "f-refs-absent": {k: v for k, v in entry("f-refs-absent").items()
                          if k != "record_refs"},
        "not-a-mapping": "nope",
    }
    commits = tl.attempt_commits_from_session_history(history)
    assert set(commits) == {"a-ok"}, (
        "only the well-formed entry may become provenance"
    )
    assert commits["a-ok"].record_refs == ("rec-a-ok",)
    assert tl.attempt_commits_from_session_history(None) == {}
    assert tl.attempt_commits_from_session_history("garbage") == {}


def test_boundary_reads_the_sessions_snapshot_not_an_arbitrary_attribute(live):
    """Provenance comes from ``snapshot()``, so ``session.data`` cannot steer it.

    Each stub below exposes two different histories: the one ``snapshot()`` serves
    (what a client would see) and a different one on a plain ``data`` attribute. If
    the boundary read ``data`` the two results below would swap, so the assertion
    pins the access path rather than merely the outcome.

    For ``capability_attempts`` specifically the snapshot and the raw bag hold the
    same content, so no exfiltration path is live today; this pins the access path
    so it cannot start reading elsewhere unnoticed.
    """
    store = capp._open_session_store(STUB_REF)
    record = _record(
        session_ref=STUB_REF,
        execution_ref="fabric-execution:stub",
        execution_attempt_id="fabric-attempt:stub",
        control_key=KEY,
        local_key="stub",
    )
    store.put(record)
    rid = record.observation_id

    genuine = {tl.SESSION_ATTEMPT_HISTORY_KEY: {
        "fabric-attempt:stub": {
            "execution_ref": record.execution_ref,
            "execution_attempt_id": record.execution_attempt_id,
            "mode": MODE_AUTHORITATIVE_FABRIC,
            "record_refs": [rid],
        },
    }}
    # Names a committed record, but was authored by nothing the runtime knows.
    forged = {tl.SESSION_ATTEMPT_HISTORY_KEY: {
        "fabric-attempt:forged": {
            "execution_ref": "fabric-execution:forged",
            "execution_attempt_id": "fabric-attempt:forged",
            "mode": MODE_AUTHORITATIVE_FABRIC,
            "record_refs": [rid],
        },
    }}

    class Stub:
        sid = "stub"

        def __init__(self, snap, raw):
            self._snap = snap
            self.data = raw

        def snapshot(self, since=0):
            return {"data": self._snap}

    def labels_for(snap, raw):
        view = capp.compliance_view_for_session(
            {f"{ISO}:{CONTROL}": [rid]},
            session_ref=STUB_REF,
            session=Stub(snap, raw),
        )
        return view.rows[0].tested_label

    # Genuine history in the snapshot, forged history on ``data``.
    assert labels_for(genuine, forged) == tl.COMPLIANCE_LABEL_TESTED, (
        "the snapshot-supplied attempt must resolve even when data disagrees"
    )
    # Forged history in the snapshot, genuine history on ``data``.
    assert labels_for(forged, genuine) != tl.COMPLIANCE_LABEL_TESTED, (
        "the boundary must not fall back to session.data when snapshot() is thin"
    )


def test_door_normalizer_omits_attempts_that_never_finished():
    """An attempt with no delivered payload is absent, not present-but-unproven."""
    assert tl.attempt_commits_from_door(FinishedEventDoor()) == {}
    assert tl.attempt_commits_from_door(None) == {}