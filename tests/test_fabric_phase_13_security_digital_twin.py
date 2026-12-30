"""Focused tests for the CAP-EXV-TWIN security-digital-twin projection engine
(Phase 13, P13-01).

P13-01 (roadmap ``06`` line 46 — LIVING SECURITY MODEL / SECURITY DIGITAL TWIN;
WAVE-4 §7 lines 188-190 — "materialized derived projections with source-
referenced, rebuildable, invalidatable, freshness-aware, tenant-scoped,
retention-aware invariants (P0-07)"; ``10`` DT-005/DT-006/DT-011/DT-012/DT-013)
verifies that OP-EXV-TWIN materializes the twin over the EXISTING
organization-memory infrastructure (CAP-EXV-OSM):

- **Truth cells** (DT-005): per (canonical asset, question) truth state +
  authority envelope derived from the WEAKEST source cell of the asset's LATEST
  change-ledger record — authority NEVER above ``derived``, never ``observed``;
- **Coverage map** (DT-006): per (canonical asset, question) answered / current /
  stale / never, derived from the observation history (durable entries +
  derivation-on-read surface, DT-012);
- **Provenance certificates** (DT-013): every projection embeds
  version/freshness/provenance exactly like the current envelopes.

Phase-13 carry-forward invariants the slice proves:

- **A projected model must NEVER imply fresh testing or execution authorization
  (10 §1 TAX-A5):** every twin record carries ``execution_authorization="none"``
  and ``fresh_testing=False``, no ``authorization_refs``, no
  ``execution_selection``, no ``would_execute_here``; the engine reads ONLY the
  durable org-memory store (no raw observation documents, no provider launch, no
  probe/scan/execution, no egress), and freshness is about the SOURCE observation
  epoch, never the computation instant — a freshly-computed projection of an OLD
  source renders STALE even when computed this second. A ``current`` cell is a
  statement about a PAST observation, not a license for a new one.
- **Tenant isolation (carried from P12-06, DT-008):** the twin engine FAILS
  CLOSED on any store that is not the caller's own owner-scoped store, and
  ``twin_snapshot`` returns exactly ``None`` (404-no-oracle) for anyone who
  cannot address their own twin; a shared asset NAME never grants cross-org
  access.
- **Evidence provenance (carried from P12-05/P12-06, DT-011):** every twin
  record carries ``source_ledger_digests`` (durable ids + canonical digests of
  its SOURCE change-ledger entries), is rebuildable from them
  (``verify_twin_sources`` / whole-store ``verify_derivation_sources`` clean),
  is invalidatable/superseded on read when a source cell changes, ships a
  freshness envelope FROZEN at derivation, is tenant-scoped, and obeys the same
  retention cascades (twin records citing evicted sources are evicted WITH them).
  Reconciliation equivalence masks ONLY the two DOCUMENTED capture-time paths
  (payload top level + the nested ``provenance_certificate``) — never a
  semantic value that merely SHARES the name ``stale``/``expired`` — so an
  exact replay across a wall-clock boundary preserves the FIRST-derivation
  certificate byte-identical while changed source content or a changed
  freshness policy gives a DISTINCT identity or an IntegrityConflictError
  (never a silent acceptance). Read-side freshness (``twin_cell_status`` /
  ``twin_coverage``) is recomputed from the SOURCE epoch at read time
  (derivation-on-read, DT-012): a cell captured fresh STILL reads stale once
  its envelope passes, even though the persisted certificate is frozen at the
  fresh capture.
- **Finding discipline (P0-07):** twin records NEVER render as security
  findings, NEVER rank, NEVER re-correlate (``EXV-TWIN-TRUTH-CELL-1.0`` /
  ``EXV-TWIN-COVERAGE-1.0``, deterministic read-time classification by
  ``derivation_rule_id``).

Nothing here ever launches a provider, probes, scans, executes, or touches the
network.
"""

from __future__ import annotations

import types
from dataclasses import replace
from pathlib import Path

import pytest

from aegis.fabric import asset_memory as memory
from aegis.fabric import capability_app as app
from aegis.fabric import security_twin as twin
from aegis.fabric.records import (
    TWIN_COVERAGE_DERIVATION_RULE_ID,
    TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
    IntegrityConflictError,
    RecordStore,
    canonical_payload_digest,
    is_fabric_decision_record,
    is_twin_coverage_derived,
    is_twin_truth_cell_derived,
    persistence_equivalence_digest,
    reconcile_derived_record,
    render_as_security_finding,
    source_finding,
)
from aegis.fabric.types import EXTENT_FULL, EXTENT_NONE

M = 1735689600  # 2026-01-01T00:00:00 UTC


def observation(epoch, *, org="acme", name="Web-01", asset_type="host",
                tested=True, tested_cells=None, cells=None, source_ref=None,
                source_session=None, source_authority=None, note=None):
    if tested_cells is None:
        tested_cells = () if not tested else None
    cells = cells if cells is not None else {"tls.version": "1.2",
                                             "tls.enabled": True}
    obs = {
        "org_id": org,
        "asset": {"type": asset_type, "name": name},
        "observed_at_epoch": epoch,
        "tested": tested,
    }
    if tested_cells is not None:
        obs["tested_cells"] = list(tested_cells)
    obs["cells"] = dict(cells)
    if source_ref is not None:
        obs["source_observation_ref"] = source_ref
    if source_session is not None:
        obs["source_session_ref"] = source_session
    if source_authority is not None:
        obs["source_authority"] = source_authority
    if note is not None:
        obs["note"] = note
    return obs


def org_store(org: str) -> RecordStore:
    return RecordStore(session_ref=memory.memory_session_ref(org),
                       store_path=store_path(memory.memory_session_ref(org)))


def store_path(session_ref: str) -> Path:
    root = _STORE_ROOT if _STORE_ROOT is not None else Path().cwd()
    return root / f"{session_ref.replace(':', '_')}.json"


_STORE_ROOT: Path = None


@pytest.fixture(autouse=True)
def _scope_store_root(tmp_path):
    global _STORE_ROOT
    _STORE_ROOT = tmp_path
    yield
    _STORE_ROOT = None


def run_memory(store, observations, *, now_epoch=M + 500,
               execution_ref="exec:osm", execution_attempt_id="at:osm"):
    return memory.run_asset_memory_engine(
        session=None,
        session_ref="session:osm",
        execution_ref=execution_ref,
        execution_attempt_id=execution_attempt_id,
        record_store=store,
        org_boundary="acme",
        observations=observations,
        now_epoch=now_epoch,
    )


def run_twin(store, questions, *, now_epoch=M + 500, owner=None,
             execution_ref="exec:twin", execution_attempt_id="at:twin",
             ttl_epochs=None):
    kwargs = {
        "session": None,
        "session_ref": "session:twin",
        "execution_ref": execution_ref,
        "execution_attempt_id": execution_attempt_id,
        "record_store": store,
        "org_boundary": "acme",
        "questions": questions,
        "now_epoch": now_epoch,
        "owner": owner,
    }
    if ttl_epochs is not None:
        kwargs["truth_cell_ttl_epochs"] = ttl_epochs
    return twin.run_twin_projection(**kwargs)


Q = {"SQ-CCD-001": ("tls.version", "tls.enabled"),
     "SQ-VER-001": ("tls.version",)}


def truth_cells(store):
    return sorted(
        (r for r in store.records()
         if r.derivation_rule_id == TWIN_TRUTH_CELL_DERIVATION_RULE_ID),
        key=lambda r: r.semantic_payload["observed_at_epoch"],
    )


def coverage_records(store):
    return sorted(
        (r for r in store.records()
         if r.derivation_rule_id == TWIN_COVERAGE_DERIVATION_RULE_ID),
        key=lambda r: (r.semantic_payload["canonical_asset_key"],
                       r.semantic_payload["question_id"]),
    )


def seeded_store(seed=("obs:1",), *, tests=("tls.version", "tls.enabled"),
                 org="acme"):
    """A durable org-memory store with one TESTED observation of Web-01."""
    store = org_store(org)
    run_memory(store, [observation(M, source_ref=seed[0])])
    return store


# ---------------------------------------------------------------------------
# A. Twin truth cells (DT-005)
# ---------------------------------------------------------------------------


def test_truth_cell_present_from_latest_source():
    store = seeded_store()
    out = run_twin(store, Q)
    assert out.terminal_state == "COMPLETED"
    assert out.completion_extent == EXTENT_FULL
    assert out.provider_started is False
    assert out.provider_interacted_with_target is False
    cells = truth_cells(store)
    assert len(cells) == 2
    by_q = {p["question_id"]: p for p in (r.semantic_payload for r in cells)}
    assert by_q["SQ-CCD-001"]["truth_state"] == "present"
    assert by_q["SQ-CCD-001"]["value"] == {
        "tls.version": "1.2", "tls.enabled": True}
    assert by_q["SQ-VER-001"]["truth_state"] == "present"
    assert by_q["SQ-VER-001"]["value"] == {"tls.version": "1.2"}
    assert by_q["SQ-CCD-001"]["observed_at_epoch"] == M
    assert by_q["SQ-CCD-001"]["tested"] is True


def test_truth_cell_absent_only_on_explicit_tested_absence():
    store = seeded_store()
    run_memory(store, [observation(
        M + 100, tested=True, cells={},
        tested_cells=("tls.version", "tls.enabled"),
    )])
    run_twin(store, Q, now_epoch=M + 500)
    cells = truth_cells(store)
    latest = cells[-1]
    assert latest.semantic_payload["truth_state"] == "absent"
    assert latest.semantic_payload["value"] == {}


def test_truth_cell_unobserved_when_untested_gap():
    store = seeded_store()
    run_memory(store, [observation(M + 100, tested=False)])
    run_twin(store, Q, now_epoch=M + 500)
    latest = truth_cells(store)[-1]
    # the untested round tested NOTHING, so the derived truth state is honestly
    # unobserved (no synthesis, TRUTH-7) even though the ledger still carries
    # the previously-known cell values
    assert latest.semantic_payload["tested"] is False
    assert latest.semantic_payload["truth_state"] == "unobserved"


def test_truth_cell_reads_latest_source_round_only():
    store = seeded_store()
    run_memory(store, [observation(
        M + 100, cells={"tls.version": "1.3", "tls.enabled": True},
    )])
    run_twin(store, Q, now_epoch=M + 500)
    cells = truth_cells(store)
    assert len(cells) == 2  # ONE projection pass derives ONLY the latest round
    for rec in cells:
        p = rec.semantic_payload
        assert p["observed_at_epoch"] == M + 100
        assert p["value"]["tls.version"] == "1.3"


# ---------------------------------------------------------------------------
# B. Coverage map (DT-006)
# ---------------------------------------------------------------------------


def test_coverage_current_when_tested_and_fresh():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    by_q = {p["question_id"]: p for p in
            (r.semantic_payload for r in coverage_records(store))}
    assert by_q["SQ-CCD-001"]["state"] == "current"
    assert by_q["SQ-CCD-001"]["answered"] is True
    assert by_q["SQ-CCD-001"]["truth_cell_count"] == 1
    assert by_q["SQ-VER-001"]["state"] == "current"


def test_coverage_answered_when_untested_round():
    store = seeded_store()
    run_memory(store, [observation(M + 100, tested=False)])
    run_twin(store, Q, now_epoch=M + 200)
    by_q = {p["question_id"]: p for p in
            (r.semantic_payload for r in coverage_records(store))}
    assert by_q["SQ-CCD-001"]["state"] == "answered"
    assert by_q["SQ-CCD-001"]["answered"] is True


def test_coverage_stale_when_source_expired_fresh_computation():
    # The freshness envelope is measured from the SOURCE epoch, never the
    # computation instant: a freshly-computed projection of an OLD source is
    # stale even when computed right now. This is the "never implies fresh
    # testing" honesty property.
    store = seeded_store()
    late = M + 40 * 86400  # 40 days after the observed source (ttl 30d)
    out = run_twin(store, Q, now_epoch=late, ttl_epochs=30 * 86400)
    cells = truth_cells(store)
    assert cells[-1].semantic_payload["stale"] is True
    assert cells[-1].semantic_payload["expired"] is True
    assert out.completion_extent == EXTENT_FULL
    entry = twin.twin_coverage(
        store, org_boundary="acme", questions=Q, now_epoch=late)
    assert entry[0]["state"] == "stale"
    assert entry[0]["cell_status"] == "stale"
    # a FRESH execution at an even later instant STILL derives a stale cell
    run_twin(store, Q, now_epoch=late + 1000, ttl_epochs=30 * 86400,
             execution_ref="exec:twin2", execution_attempt_id="at:twin2")
    assert truth_cells(store)[-1].semantic_payload["stale"] is True


# ---------------------------------------------------------------------------
# C. Authority envelope (P0-07 / TRUTH-8)
# ---------------------------------------------------------------------------


def test_authority_is_weakest_source_never_observed():
    store = org_store("acme")
    run_memory(store, [observation(M, source_authority="observed")])
    run_twin(store, Q)
    cell = truth_cells(store)[0].semantic_payload
    # the memory ledger inherits the weakest authority across the source round
    # (the declared OBSERVED source is weakened by the prior-derived fallback);
    # the twin projection itself NEVER claims observed.
    assert cell["authority_envelope"] == "derived"
    assert cell["projection_authority"] == "derived"
    assert cell["authority_envelope"] != "observed"
    assert cell["projection_authority"] != "observed"


def test_hypothesis_source_drags_authority_to_hypothesis():
    store = org_store("acme")
    run_memory(store, [observation(M, source_authority="hypothesis")])
    run_twin(store, Q)
    cell = truth_cells(store)[0].semantic_payload
    assert cell["authority_envelope"] == "hypothesis"
    assert cell["projection_authority"] == "hypothesis"


def test_twin_records_never_findings_never_rankable():
    store = seeded_store()
    run_twin(store, Q)
    for rec in store.records():
        if rec.derivation_rule_id not in (
            TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
            TWIN_COVERAGE_DERIVATION_RULE_ID,
        ):
            continue
        assert render_as_security_finding(rec) is False
        assert source_finding(rec) is False
        assert is_fabric_decision_record(rec) is True
        assert is_twin_truth_cell_derived(rec) == (
            rec.derivation_rule_id == TWIN_TRUTH_CELL_DERIVATION_RULE_ID
        )
        assert is_twin_coverage_derived(rec) == (
            rec.derivation_rule_id == TWIN_COVERAGE_DERIVATION_RULE_ID
        )
        p = rec.semantic_payload
        assert p["never_a_finding"] is True
        assert p["execution_selection"] is False
        assert p["would_execute_here"] is False
        assert p["auto_promoted"] is False


# ---------------------------------------------------------------------------
# D. Provenance certificate (DT-013) + source verification (DT-011)
# ---------------------------------------------------------------------------


def test_provenance_certificate_embeds_version_freshness_and_provenance():
    store = seeded_store()
    run_twin(store, Q)
    for rec in store.records():
        if rec.derivation_rule_id not in (
            TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
            TWIN_COVERAGE_DERIVATION_RULE_ID,
        ):
            continue
        cert = rec.semantic_payload["provenance_certificate"]
        assert cert["version"] == "1.0"
        assert cert["rule_id"] == rec.derivation_rule_id
        assert set(cert["source_authorities"]) == set(
            rec.semantic_payload["source_authorities"])
        assert cert["source_count"] == 1
        assert key_in(cert, "observed_at_epoch")
        assert key_in(cert, "expired")
        assert key_in(cert, "stale")
        assert cert["execution_authorization"] == "none"
        assert cert["fresh_testing"] is False
        p = rec.semantic_payload
        assert p["execution_authorization"] == "none"
        assert p["fresh_testing"] is False


def key_in(mapping, key):
    return key in mapping


def test_verify_twin_sources_clean_and_detects_missing_source():
    store = seeded_store()
    run_twin(store, Q)
    assert twin.verify_twin_sources(store) == ()
    assert memory.verify_derivation_sources(store) == ()
    # drop the source change-ledger -> the twin audit must report it
    cell = truth_cells(store)[0]
    source = store.get(cell.semantic_payload["source_observation_id"])
    assert source is not None
    store.drop(source.observation_id)
    violations = twin.verify_twin_sources(store)
    assert any(TWIN_TRUTH_CELL_DERIVATION_RULE_ID in v
               and "missing change-ledger source" in v for v in violations)


def test_twin_source_digests_bind_to_on_disk_sources():
    store = seeded_store()
    run_twin(store, Q)
    for rec in store.records():
        if rec.derivation_rule_id not in (
            TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
            TWIN_COVERAGE_DERIVATION_RULE_ID,
        ):
            continue
        for source_id, digest in rec.semantic_payload[
                "source_ledger_digests"].items():
            source = store.get(source_id)
            assert source is not None
            assert canonical_payload_digest(source) == digest


# ---------------------------------------------------------------------------
# E. Never implies fresh testing / execution authorization (10 §1 TAX-A5)
# ---------------------------------------------------------------------------


def test_twin_records_carry_no_execution_or_testing_authorization():
    store = seeded_store()
    out = run_twin(store, Q)
    assert out.provider_started is False
    assert out.provider_interacted_with_target is False
    for rec in store.records():
        if rec.derivation_rule_id not in (
            TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
            TWIN_COVERAGE_DERIVATION_RULE_ID,
        ):
            continue
        assert rec.authorization_refs == ()
        assert rec.semantic_payload["execution_authorization"] == "none"
        assert rec.semantic_payload["fresh_testing"] is False
        assert rec.semantic_payload["execution_selection"] is False
        assert rec.semantic_payload["would_execute_here"] is False
        assert rec.semantic_payload["possible_attack_path"] is False


def test_twin_cannot_fabricate_from_empty_store():
    # The twin reads ONLY the durable org-memory store: with no memory
    # whatsoever it derives NOTHING (no synthesis path, no fabrication).
    store = org_store("acme")
    out = run_twin(store, Q)
    assert out.completion_extent == EXTENT_NONE
    assert out.truth_cells_written == 0
    assert store.records() == ()


def test_twin_engine_takes_no_observation_documents():
    import inspect
    params = inspect.signature(twin.run_twin_projection).parameters
    assert "observations" not in params
    assert "record_store" in params


# ---------------------------------------------------------------------------
# F. Replay reconcile + supersede/invalidation (DT-011)
# ---------------------------------------------------------------------------


def test_replay_reconciles_zero_written_and_preserves_first_certificate():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    captured = {r.observation_id: (canonical_payload_digest(r),
                                   r.semantic_payload.get(
                                       "provenance_certificate"))
                for r in store.records()}
    # identical execution identity over the SAME durable sources, evaluated at a
    # LATER instant: reconciled, 0 written — the FIRST-captured evaluation time
    # AND the frozen provenance certificate are preserved byte-identical
    # (reconciliation equivalence covers ONLY the documented capture-time paths).
    out = run_twin(store, Q, now_epoch=M + 500)
    assert out.truth_cells_written == 0
    assert out.coverage_written == 0
    assert out.truth_cells_reconciled == 2
    assert out.coverage_reconciled == 2
    for rec in store.records():
        digest, cert = captured[rec.observation_id]
        assert canonical_payload_digest(rec) == digest
        assert rec.semantic_payload.get("provenance_certificate") == cert
        if rec.derivation_rule_id in (
            TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
            TWIN_COVERAGE_DERIVATION_RULE_ID,
        ):
            assert rec.semantic_payload["memory_evaluated_at_epoch"] == M + 10
    assert store.integrity_conflicts() == ()


def test_changed_freshness_policy_conflicts_same_durable_id():
    store = seeded_store()
    out = run_twin(store, Q, now_epoch=M + 10, ttl_epochs=30 * 86400)
    assert out.truth_cells_written == 2
    assert out.coverage_written == 2
    counts = len(store.records())
    digests = {r.observation_id: canonical_payload_digest(r)
               for r in store.records()}
    # SAME execution identity + SAME durable sources but a DIFFERENT freshness
    # policy (ttl): the policy is a semantic input, never a masked capture-time
    # field -> IntegrityConflictError, never a silent acceptance (P12-05), and
    # the FIRST durable capture is untouched.
    with pytest.raises(IntegrityConflictError):
        run_twin(store, Q, now_epoch=M + 10, ttl_epochs=10 * 86400)
    assert len(store.records()) == counts
    for rec in store.records():
        assert canonical_payload_digest(rec) == digests[rec.observation_id]
    assert store.integrity_conflicts() == ()


def test_reconciliation_mask_is_path_scoped_never_name_scoped():
    # A source cell LITERALLY named "stale" is a semantic input. Its value must
    # stay digest-bearing: a same-id re-derivation with a CHANGED value raises
    # IntegrityConflictError, never a silent reconcile (a name-based deep mask
    # would have hidden exactly this change).
    qs = {"SQ-ENV-001": ("stale",)}
    store = org_store("acme")
    run_memory(store, [observation(
        M, cells={"stale": False, "tls.version": "1.3"},
    )])
    run_twin(store, qs, now_epoch=M + 10)
    cell = next(r for r in truth_cells(store)
                if r.semantic_payload["question_id"] == "SQ-ENV-001")
    payload = cell.semantic_payload
    assert payload["value"] == {"stale": False}

    tampered = replace(
        cell,
        semantic_payload={**payload, "value": {"stale": True}},
    )
    assert tampered.observation_id == cell.observation_id
    assert persistence_equivalence_digest(tampered) != \
        persistence_equivalence_digest(cell)
    with pytest.raises(IntegrityConflictError):
        reconcile_derived_record(store, tampered)
    assert store.get(cell.observation_id).semantic_payload["value"] == \
        {"stale": False}

    # ONLY the documented capture-time paths — payload top level + inside the
    # provenance certificate — are equivalence-masked, so an exact replay at a
    # LATER wall-clock reconciles: the FIRST fresh capture is preserved.
    replayed_at_later_clock = replace(
        cell,
        semantic_payload={**payload,
                          "evaluated_at_epoch": M + 999,
                          "memory_evaluated_at_epoch": M + 999,
                          "expired": True,
                          "stale": True,
                          "provenance_certificate": {
                              **payload["provenance_certificate"],
                              "evaluated_at_epoch": M + 999,
                              "expired": True,
                              "stale": True,
                          }},
    )
    assert persistence_equivalence_digest(replayed_at_later_clock) == \
        persistence_equivalence_digest(cell)
    assert reconcile_derived_record(store, replayed_at_later_clock) is False
    durable = store.get(cell.observation_id)
    assert durable.semantic_payload["expired"] is False
    assert durable.semantic_payload["provenance_certificate"]["expired"] is False


def test_read_recognizes_expiry_even_when_certificate_was_fresh_at_capture():
    # A cell captured FRESH at M+10 (frozen cert: stale=False, expired=False)
    # must STILL read STALE once now passes its envelope — the read freshness is
    # derived from the SOURCE epoch AT READ TIME (DT-012 derivation-on-read),
    # never trusted to the possibly-fresh frozen flags, and never requires a new
    # projection pass.
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    cell = truth_cells(store)[0]
    cert = cell.semantic_payload["provenance_certificate"]
    assert cert["stale"] is False and cert["expired"] is False
    late = M + 40 * 86400  # 40 days after the observed source (SAME default ttl)
    assert twin.twin_cell_status(store, cell, now_epoch=late) == "stale"
    entry = twin.twin_coverage(
        store, org_boundary="acme", questions=Q, now_epoch=late)[0]
    assert entry["state"] == "stale"
    assert entry["cell_status"] == "stale"
    assert entry["expired"] is True
    # the DURABLE certificate stays frozen at its FIRST (fresh) capture: the
    # read recognized the expiry WITHOUT rewriting or re-deriving anything.
    durable = store.get(cell.observation_id)
    assert durable.semantic_payload["provenance_certificate"]["stale"] is False
    assert durable.semantic_payload["provenance_certificate"]["expired"] is False
    assert store.integrity_conflicts() == ()


def test_new_source_round_supersedes_old_cell():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    first = truth_cells(store)[0]
    assert twin.twin_cell_status(store, first, now_epoch=M + 10) == "current"

    run_memory(store, [observation(
        M + 100, cells={"tls.version": "1.3", "tls.enabled": True},
    )])
    out = run_twin(store, Q, now_epoch=M + 500,
                   execution_ref="exec:twin2", execution_attempt_id="at:twin2")
    assert out.superseded_cells >= 2
    # the OLD durable cell stays (append-only) but now renders SUPERSEDED
    assert twin.twin_cell_status(store, first, now_epoch=M + 500) == \
        "superseded"
    # the NEWEST cell, from the LATER source round, is the live current one
    ccd = [r for r in truth_cells(store)
           if r.semantic_payload["question_id"] == "SQ-CCD-001"]
    newest_round = max(ccd, key=lambda r: r.semantic_payload["observed_at_epoch"])
    # changed source content -> a DISTINCT durable identity (never a rewrite of
    # the old id), bound to the DIFFERENT source round (DT-011)
    assert newest_round.observation_id != first.observation_id
    assert newest_round.semantic_payload["source_observation_id"] != \
        first.semantic_payload["source_observation_id"]
    assert twin.twin_cell_status(store, newest_round, now_epoch=M + 500) == \
        "current"


def test_read_invalidates_before_reprojection_without_new_record():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    cell = truth_cells(store)[0]
    assert twin.twin_cell_status(store, cell, now_epoch=M + 10) == "current"
    # NEW memory round arrives but NO projection pass ran yet: the previous cell
    # is NO LONGER the newest source -> it renders stale until re-projected
    run_memory(store, [observation(
        M + 50, cells={"tls.version": "1.3", "tls.enabled": True},
    )])
    assert twin.twin_cell_status(store, cell, now_epoch=M + 10) == "stale"
    entry = twin.twin_coverage(
        store, org_boundary="acme", questions=Q, now_epoch=M + 10)
    assert entry[0]["state"] in ("stale",)
    # ... and a fresh projection pass re-anchors to the newest source
    run_twin(store, Q, now_epoch=M + 10,
             execution_ref="exec:twin2", execution_attempt_id="at:twin2")
    newest = truth_cells(store)[-1]
    assert twin.twin_cell_status(store, newest, now_epoch=M + 10) == "current"


# ---------------------------------------------------------------------------
# G. Tenant/ownership gates (DT-008, P12-06 carry-forward)
# ---------------------------------------------------------------------------


def test_owner_gate_fails_closed_on_other_owner_store():
    alice = RecordStore(session_ref=memory.memory_session_ref("acme", "alice"),
                        store_path=store_path(
                            memory.memory_session_ref("acme", "alice")))
    # anonymous caller cannot project into alice's store (fail closed)
    denied = run_twin(alice, Q, owner=None)
    assert denied.completion_extent == EXTENT_NONE
    assert denied.truth_cells_written == 0
    assert "ownership/tenant scoping DENIES" in denied.status_message
    # alice CAN project her own store (nothing there yet -> no assets)
    ok = run_twin(alice, Q, owner="alice")
    assert ok.terminal_state == "COMPLETED"
    assert ok.completion_extent == EXTENT_NONE


def test_snapshot_is_404_no_oracle_across_owner_and_org():
    store = seeded_store()
    run_twin(store, Q)
    assert store.records() != ()
    assert twin.twin_snapshot(store, org_boundary="acme",
                              principal="bob") is None
    assert twin.twin_snapshot(store, org_boundary="othercorp") is None
    snapshot = twin.twin_snapshot(store, org_boundary="acme")
    assert snapshot is not None
    assert len(snapshot) == 4  # 2 truth cells + 2 coverage entries


# ---------------------------------------------------------------------------
# H. Client-safe read surface (DT-009/DT-012)
# ---------------------------------------------------------------------------


def test_client_projection_hides_internal_fields():
    store = seeded_store()
    run_twin(store, Q)
    cell = next(r for r in truth_cells(store)
                if r.semantic_payload["question_id"] == "SQ-CCD-001")
    project = twin.client_twin_projection(cell)
    for secret_key in ("canonical_asset_key", "source_observation_id",
                       "source_ledger_digests", "memory_evaluated_at_epoch",
                       "supersedes_observation_id"):
        assert secret_key not in project
    assert project["question_id"] == "SQ-CCD-001"
    assert project["truth_state"] == "present"
    assert project["execution_authorization"] == "none"
    assert project["fresh_testing"] is False
    cert = project["provenance_certificate"]
    assert "source_authorities" in cert
    assert "source_count" in cert
    assert "source_ledger_digests" not in cert


def test_client_read_surface_snapshot_is_internal_free():
    store = seeded_store()
    run_twin(store, Q)
    snap = twin.twin_snapshot(store, org_boundary="acme")
    assert snap is not None
    for entry in snap:
        assert "canonical_asset_key" not in entry
        assert "session_ref" not in entry
        assert "derivation_rule_id" not in entry


# ---------------------------------------------------------------------------
# I. Application path (P13-01 through the real conduit)
# ---------------------------------------------------------------------------


def _monkey_conduit_context(monkeypatch, tmp_path, org, observations=None,
                            questions=None, principal=None, twin_ctx=True):
    monkeypatch.setattr(app, "_fabric_refs", lambda **_: (
        "session:phase13", "exec:phase13", "at:phase13", 1,))
    sid = memory.memory_session_ref(org, principal)

    def fake_memory_path(boundary, owner_=principal):
        return tmp_path / "fabric" / \
            f"{memory.memory_session_ref(boundary, owner_).replace(':', '_')}.json"

    monkeypatch.setattr(app, "_memory_store_path", fake_memory_path)
    monkeypatch.setattr(
        app, "_load_session_asset_memory_context",
        lambda sref: types.SimpleNamespace(
            sid=sid, data={"org_id": org, "observations": list(observations or [])},
        ),
    )
    monkeypatch.setattr(
        app, "_load_session_security_twin_context",
        (lambda sref: types.SimpleNamespace(
            sid=sid, data={"org_id": org, "questions": questions},
        )) if twin_ctx else (lambda sref: None),
    )
    return sid, fake_memory_path


def test_twin_app_path_projects_over_durable_memory(tmp_path, monkeypatch):
    org = "acme"
    observations = [observation(M + 10, source_ref="obs:1")]
    sid, fake_memory_path = _monkey_conduit_context(
        monkeypatch, tmp_path, org, observations=observations, questions=Q,
    )

    mem = app.run_capability(memory.OPERATION_ID, "https://t.test")
    assert mem.terminal_state == "COMPLETED"
    assert mem.engine_key == "organization_memory"

    result = app.run_capability(twin.OPERATION_ID, "https://t.test")
    assert result.operation_id == "OP-EXV-TWIN"
    assert result.capability_id == "CAP-EXV-TWIN"
    assert result.provider_id == "PROV-EXV-TWIN"
    assert result.engine_key == "security_twin"
    assert result.terminal_state == "COMPLETED"
    assert result.provider_interacted_with_target is False
    assert result.finding_count == 0
    assert result.clean is True
    assert result.record_count == 4  # 2 truth cells + 2 coverage entries

    # durable across a FRESH process: reopen the raw durable store
    reloaded = RecordStore(session_ref=sid, store_path=fake_memory_path(org))
    assert len(truth_cells(reloaded)) == 2
    assert len(coverage_records(reloaded)) == 2
    assert twin.verify_twin_sources(reloaded) == ()
    # replay through the conduit reconciles (0 written)
    result2 = app.run_capability(twin.OPERATION_ID, "https://t.test")
    assert result2.record_count == 0
    assert reloaded.integrity_conflicts() == ()


def test_twin_app_path_fails_closed_without_declared_context(
        tmp_path, monkeypatch):
    org = "acme"
    observations = [observation(M + 10, source_ref="obs:1")]
    sid, fake_memory_path = _monkey_conduit_context(
        monkeypatch, tmp_path, org, observations=observations, questions=Q,
        twin_ctx=False,
    )
    app.run_capability(memory.OPERATION_ID, "https://t.test")
    result = app.run_capability(twin.OPERATION_ID, "https://t.test")
    assert result.completion_extent == EXTENT_NONE
    assert result.record_count == 0
    assert result.terminal_state == "COMPLETED"

    # the shared acme memory store was never touched by the twin
    reloaded = RecordStore(session_ref=sid, store_path=fake_memory_path(org))
    assert truth_cells(reloaded) == []