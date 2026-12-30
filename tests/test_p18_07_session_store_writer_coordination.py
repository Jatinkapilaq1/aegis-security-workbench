"""Phase 18 prerequisite: session-store writer coordination (OBS-006 §20.6).

Independent ``RecordStore`` instances over one durable session file used to
clobber each other's records: each held its own in-memory view loaded at
construction, so the second writer persisted ITS view and dropped the first
writer's records (lost update). The fix coordinates the complete
read-validate-merge-write under a per-path lock and re-reads durable records
before persisting.

These tests establish the coordination, not phase completion: target contact and
OBS-007 remain explicit producer gaps.
"""
from __future__ import annotations

import threading
from datetime import datetime, timezone

from aegis.fabric.records import (
    CLASS_TARGET_OBSERVATION,
    KIND_POSITIVE,
    MODE_AUTHORITATIVE_FABRIC,
    RECORD_COMMITMENT_DURABLE,
    WRITE_STATUS_IDEMPOTENT_NOOP,
    WRITE_STATUS_WRITTEN,
    CrossSessionError,
    IntegrityConflictError,
    ObservationRecord,
    RecordStore,
    derive_observation_id,
    shared_store_path_lock,
)


def _record(session_ref: str, key: str, *, payload: str = "positive",
            ) -> ObservationRecord:
    oid = derive_observation_id(
        session_ref=session_ref,
        execution_ref="exec-" + key,
        execution_attempt_id="attempt-" + key,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        producer_id="ADP-1",
        producer_version="2.0",
        local_record_key=key,
    )
    return ObservationRecord(
        observation_id=oid,
        record_class=CLASS_TARGET_OBSERVATION,
        record_kind=KIND_POSITIVE,
        observed_at_utc=datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        execution_mode=MODE_AUTHORITATIVE_FABRIC,
        capability_id="CAP-1",
        operation_id="OP-1",
        execution_ref="exec-" + key,
        execution_attempt_id="attempt-" + key,
        session_ref=session_ref,
        commitment=RECORD_COMMITMENT_DURABLE,
        process_boot_id="boot-1",
        provider_id="PROV-1",
        adapter_id="ADP-1",
        provider_version="1.0",
        adapter_version="2.0",
        normalizer_schema_version="1.0",
        target_refs=("tgt-1",),
        evidence_refs=("evid:x:ev:" + key,),
        raw_artifact_refs=("artifact:evid:x:ev:" + key,),
        semantic_payload={"polarity": payload},
    )


def _reopened(path, session_ref: str = "s1") -> RecordStore:
    return RecordStore(session_ref=session_ref, store_path=path)


def _ids(store: RecordStore) -> set[str]:
    return {r.observation_id for r in store.records()}


def test_two_instances_do_not_lose_each_others_records(tmp_path) -> None:
    """The deterministic lost-update reproduction: both writers survive reopen.

    Instance B is constructed BEFORE A writes, so B loads an empty view. Without
    coordination B's persist clobbers A's record; the per-path lock + merge makes
    the persisted file the union.
    """
    path = tmp_path / "records.json"
    a = RecordStore(session_ref="s1", store_path=path)
    b = RecordStore(session_ref="s1", store_path=path)

    rec_a = _record("s1", "A")
    rec_b = _record("s1", "B")
    assert a.put(rec_a) == WRITE_STATUS_WRITTEN
    assert b.put(rec_b) == WRITE_STATUS_WRITTEN

    reopened = RecordStore(session_ref="s1", store_path=path)
    ids = {r.observation_id for r in reopened.records()}
    assert rec_a.observation_id in ids
    assert rec_b.observation_id in ids
    assert reopened.record_count() == 2


def test_concurrent_threads_two_instances_all_records_survive(tmp_path) -> None:
    """Two writer threads over one file lose nothing under the per-path lock."""
    path = tmp_path / "records.json"
    a = RecordStore(session_ref="s1", store_path=path)
    b = RecordStore(session_ref="s1", store_path=path)
    per_writer = 40
    errors: list[BaseException] = []

    def run(store: RecordStore, tag: str) -> None:
        try:
            for i in range(per_writer):
                store.put(_record("s1", f"{tag}-{i}"))
        except BaseException as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    ta = threading.Thread(target=run, args=(a, "a"))
    tb = threading.Thread(target=run, args=(b, "b"))
    ta.start()
    tb.start()
    ta.join()
    tb.join()

    assert not errors, errors
    reopened = RecordStore(session_ref="s1", store_path=path)
    assert reopened.record_count() == 2 * per_writer


def test_same_id_incompatible_payload_conflict_across_instances(tmp_path) -> None:
    """Two instances must still raise on a same-id different-payload replay.

    The merge re-reads the other writer's record first, so the conflict is
    detected against the PERSISTED record, not a stale empty view.
    """
    path = tmp_path / "records.json"
    a = RecordStore(session_ref="s1", store_path=path)
    b = RecordStore(session_ref="s1", store_path=path)

    first = _record("s1", "X", payload="positive")
    assert a.put(first) == WRITE_STATUS_WRITTEN

    conflicting = _record("s1", "X", payload="negative-shape")
    assert conflicting.observation_id == first.observation_id
    try:
        b.put(conflicting)
        raise AssertionError("expected IntegrityConflictError")
    except IntegrityConflictError:
        pass

    reopened = RecordStore(session_ref="s1", store_path=path)
    stored = reopened.get(first.observation_id)
    assert stored is not None
    assert dict(stored.semantic_payload) == dict(first.semantic_payload)
    assert reopened.integrity_conflicts()


def test_same_id_same_payload_across_instances_is_noop(tmp_path) -> None:
    path = tmp_path / "records.json"
    a = RecordStore(session_ref="s1", store_path=path)
    b = RecordStore(session_ref="s1", store_path=path)
    rec = _record("s1", "Y")
    assert a.put(rec) == WRITE_STATUS_WRITTEN
    assert b.put(rec) == WRITE_STATUS_IDEMPOTENT_NOOP
    assert RecordStore(session_ref="s1", store_path=path).record_count() == 1


def test_session_isolation_foreign_file_ignored_and_cross_session_rejected(
        tmp_path) -> None:
    path = tmp_path / "records.json"
    writer = RecordStore(session_ref="sA", store_path=path)
    writer.put(_record("sA", "A"))

    reader = RecordStore(session_ref="sB", store_path=path)
    assert reader.record_count() == 0

    try:
        reader.put(_record("sA", "C"))
        raise AssertionError("expected CrossSessionError")
    except CrossSessionError:
        pass


def test_store_path_lock_is_shared_by_path_and_thread_scoped(tmp_path) -> None:
    """The lock is keyed by resolved path (thread scope), as the fix relies on."""
    path = tmp_path / "records.json"
    assert shared_store_path_lock(path) is shared_store_path_lock(path)
    assert shared_store_path_lock(path) is not shared_store_path_lock(
        tmp_path / "other.json")
    # An in-memory store (no path) gets a private lock and shares no file.
    assert shared_store_path_lock(None) is not shared_store_path_lock(None)


def test_stale_instance_cannot_resurrect_a_dropped_record(tmp_path) -> None:
    """A later write from a STALE store must not undo another writer's deletion.

    The stale instance still holds the record in memory; if reconciliation only
    ADDED durable records and never subtracted them, its next persist would
    re-file the evicted record (resurrection). The durable file is authoritative
    for deletions of durable records, so the stale copy is dropped on reload.
    """
    path = tmp_path / "records.json"
    a = RecordStore(session_ref="s1", store_path=path)
    keep = _record("s1", "keep")
    doomed = _record("s1", "doomed")
    assert a.put(keep) == WRITE_STATUS_WRITTEN
    assert a.put(doomed) == WRITE_STATUS_WRITTEN

    # A second instance loads the record, then goes stale as `a` evicts it.
    stale = RecordStore(session_ref="s1", store_path=path)
    assert doomed.observation_id in _ids(stale)

    assert a.drop(doomed.observation_id) is True
    assert doomed.observation_id not in _ids(_reopened(path))

    # The stale instance's later write must not re-persist the evicted record.
    late = _record("s1", "late")
    assert stale.put(late) == WRITE_STATUS_WRITTEN

    ids = _ids(_reopened(path))
    assert doomed.observation_id not in ids, "deletion must not be resurrected"
    assert keep.observation_id in ids
    assert late.observation_id in ids
