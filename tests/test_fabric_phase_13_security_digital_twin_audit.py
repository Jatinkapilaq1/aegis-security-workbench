"""Focused tests for the CAP-EXV-TWIN ADMIN EXPORT (audit) surface
(Phase 13, P13-03 — DT-012).

DT-012 (`10_SECURITY_DIGITAL_TWIN_REQUIREMENTS.md`) enumerates the twin's query
surface as FOUR members — "client-safe estate view, per-asset dossier,
coverage/drift views, **and an admin export (audit)** — all derivation-on-read".
P13-01/P13-02 delivered the first three (`twin_snapshot`/`twin_coverage`,
`twin_estate`, `twin_estate_asset`). **P13-03** completes DT-012 with
``twin_audit_export``: the owner/tenant-operator PROOF surface for the twin — a
deterministic, gated export of EVERY durable twin projection (truth cells AND
coverage entries), each row the client-safe public projection PLUS the
audit-specific rebuild evidence (rule id/version, canonical asset NAME,
question_id, observed_at_epoch, LIVE status/coverage recomputed at the READ
instant, and the ``source_ledger_digests`` hash values that bind each projection
to its durable sources), and a whole-export ``verification`` section from
:func:`verify_twin_sources` — ``violations == ()`` means every row's source
digests resolve to matching durable sources and the operator can reproduce the
export EXACTLY from the durable store alone (DT-011 rebuildability).

Carry-forward invariants the slice proves (consistent with P13-01/P13-02):

- **Derivation-on-read (DT-012):** per-row status/coverage states are recomputed
  from the SOURCE epoch vs the READ instant — a cell captured fresh exports STALE
  audit-wide once its envelope passes, with zero durable growth and clean
  integrity;
- **Owner/tenant gate (DT-008):** ``None`` for a non-owner / other org
  (404-no-oracle); an EMPTY store exports an honest ZERO-row audit object, never
  ``None``, never fabricated;
- **Client-safe + audit evidence (DT-009/DT-011):** rows are the allow-list
  projection (no internal keys/session/exec refs, no raw content) + only the
  source DIGEST hashes as ``rebuild_evidence`` — hashes are proof, not content;
- **TAX-A5 (10 §1):** the audit object denies execution and fresh testing exactly
  like every cell — an audit export is a replay of PAST derivations, never a
  license, never a finding, never ``observed``;
- **Completeness + determinism:** an audit is never truncated and order is
  deterministic — superseded/stale cells stay exported (append-only facts), two
  exports of the same store are byte-equal in structure.

Nothing here ever launches a provider, probes, scans, executes, or touches the
network.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.fabric import asset_memory as memory
from aegis.fabric import security_twin as twin
from aegis.fabric.records import (
    TWIN_COVERAGE_DERIVATION_RULE_ID,
    TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
    RecordStore,
)

M = 1735689600  # 2026-01-01T00:00:00 UTC


def observation(epoch, *, org="acme", name="Web-01", asset_type="host",
                tested=True, tested_cells=None, cells=None, source_ref=None,
                source_authority=None):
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
    if source_authority is not None:
        obs["source_authority"] = source_authority
    return obs


def store_path(session_ref: str) -> Path:
    root = _STORE_ROOT if _STORE_ROOT is not None else Path().cwd()
    return root / f"{session_ref.replace(':', '_')}.json"


def org_store(org: str) -> RecordStore:
    ref = memory.memory_session_ref(org)
    return RecordStore(session_ref=ref, store_path=store_path(ref))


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


def seeded_store(*observations):
    store = org_store("acme")
    run_memory(store, list(observations) or [
        observation(M, source_ref="obs:1"),
    ])
    return store


def twin_record_count(store) -> int:
    return sum(1 for r in store.records()
               if r.derivation_rule_id in (
                   TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
                   TWIN_COVERAGE_DERIVATION_RULE_ID,
               ))


def export(store, **kwargs):
    return twin.twin_audit_export(store, org_boundary="acme", **kwargs)


# ---------------------------------------------------------------------------
# A. Completeness, determinism, rebuild evidence
# ---------------------------------------------------------------------------


def test_audit_exports_every_durable_twin_projection():
    store = seeded_store(
        observation(M, name="Web-01", source_ref="obs:w1"),
        observation(M, name="Web-02", source_ref="obs:w2"),
    )
    run_twin(store, Q, now_epoch=M + 10)
    out = export(store, now_epoch=M + 10)
    assert out is not None
    assert out["rows_total"] == twin_record_count(store) == 8  # 2x cells + 2x cov
    assert out["by_record_kind"] == {"truth_cell": 4, "coverage": 4}
    assert out["verification"]["sources_clean"] is True
    assert out["verification"]["violations"] == ()
    assert all(row["record_rule_id"] == TWIN_TRUTH_CELL_DERIVATION_RULE_ID
               or row["record_rule_id"] == TWIN_COVERAGE_DERIVATION_RULE_ID
               for row in out["rows"])
    every = [r for r in out["rows"] if r["record_kind"] == "truth_cell"]
    assert all(r["live_cell_status"] == "current" for r in every)
    assert all(r["rebuild_evidence"]["source_ledger_digests"]
               for r in out["rows"])
    assert all(r["rule_version"] for r in out["rows"])


def test_audit_deterministic_order_and_superseded_still_exported():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    run_memory(store, [observation(
        M + 100, cells={"tls.version": "1.3", "tls.enabled": True},
        source_ref="obs:2",
    )])
    run_twin(store, Q, now_epoch=M + 500,
             execution_ref="exec:twin2", execution_attempt_id="at:twin2")
    a = export(store, now_epoch=M + 500)
    b = export(store, now_epoch=M + 500)
    assert [r["record_rule_id"] for r in a["rows"]] == \
        [r["record_rule_id"] for r in b["rows"]]
    assert [r["observed_at_epoch"] for r in a["rows"]] == \
        [r["observed_at_epoch"] for r in b["rows"]]
    # an append-only audit keeps the superseded truth cells (4 total: 2 old + 2 new)
    assert a["rows_total"] == twin_record_count(store) == 8
    assert a["live_cell_status_buckets"]["superseded"] == 2
    assert a["live_cell_status_buckets"]["current"] == 2
    assert a["verification"]["sources_clean"] is True


def test_audit_reads_live_freshness_without_reprojection():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    before = twin_record_count(store)
    late = M + 40 * 86400
    out = export(store, now_epoch=late)
    assert out["live_cell_status_buckets"]["stale"] == 2
    assert out["live_cell_status_buckets"]["current"] == 0
    assert out["live_coverage_buckets"]["stale"] == 2
    assert twin_record_count(store) == before
    assert store.integrity_conflicts() == ()


# ---------------------------------------------------------------------------
# B. Client-safe rows + audit evidence (DT-009 / DT-011)
# ---------------------------------------------------------------------------


def test_audit_rows_are_client_safe_public_projections_only():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    out = export(store, now_epoch=M + 10)
    for row in out["rows"]:
        for secret in ("canonical_asset_key", "session_ref", "execution_ref",
                       "observation_id", "source_observation_id",
                       "memory_evaluated_at_epoch", "evaluated_at_epoch",
                       "latest_truth_cell_id", "input_refs"):
            assert secret not in row
        digests = row["rebuild_evidence"]["source_ledger_digests"]
        assert isinstance(digests, tuple) and len(digests) >= 1
        assert all(len(d) == 64 and all(c in "0123456789abcdef" for c in d)
                   for d in digests)
        assert row["canonical_asset_name"] == "web-01"
        assert row["question_id"] in {"SQ-CCD-001", "SQ-VER-001"}
    assert {r["canonical_asset_name"] for r in out["rows"]} == {"web-01"}


def test_audit_questions_filter():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    out = export(store, questions={"SQ-VER-001": ("tls.version",)},
                 now_epoch=M + 10)
    qids = {r["question_id"] for r in out["rows"]}
    assert qids == {"SQ-VER-001"}
    assert out["rows_total"] == 2  # 1 truth cell + 1 coverage row
    assert out["by_record_kind"] == {"truth_cell": 1, "coverage": 1}


# ---------------------------------------------------------------------------
# C. Gates, empty store, TAX-A5, read equivalence
# ---------------------------------------------------------------------------


def test_audit_gate_and_empty_store_fail_closed():
    store = seeded_store()
    run_twin(store, Q)
    assert twin.twin_audit_export(
        store, org_boundary="acme", principal="bob") is None
    assert twin.twin_audit_export(store, org_boundary="othercorp") is None
    empty = RecordStore(session_ref=memory.memory_session_ref("acme"),
                        store_path=_STORE_ROOT / "empty_acme.json")
    out = export(empty, now_epoch=M + 10)
    assert out is not None
    assert out["rows_total"] == 0
    assert out["by_record_kind"] == {"truth_cell": 0, "coverage": 0}
    assert out["verification"]["sources_clean"] is True
    assert out["execution_authorization"] == "none"
    assert out["fresh_testing"] is False


def test_audit_never_a_finding_and_tax_a5():
    store = seeded_store()
    run_twin(store, Q)
    out = export(store, now_epoch=M + 10)
    assert out["execution_authorization"] == "none"
    assert out["fresh_testing"] is False
    assert all(r.get("projection_authority") != "observed"
               for r in out["rows"] if "projection_authority" in r)


def test_audit_coverage_rows_match_twin_coverage_and_as_of():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    run_memory(store, [observation(
        M + 100, cells={"tls.version": "1.3", "tls.enabled": True},
        source_ref="obs:2",
    )])
    run_twin(store, Q, now_epoch=M + 500,
             execution_ref="exec:twin2", execution_attempt_id="at:twin2")
    out = export(store, questions=Q, now_epoch=M + 500)
    cov = twin.twin_coverage(store, org_boundary="acme", questions=Q,
                             now_epoch=M + 500)
    audit_by_q = {r["question_id"]: r["live_coverage_state"]
                  for r in out["rows"] if r["record_kind"] == "coverage"}
    cov_by_q = {e["question_id"]: e["state"] for e in cov}
    assert audit_by_q == cov_by_q
    assert out["as_of_epoch"] == M + 500


def test_audit_tampered_source_surfaces_the_violation():
    # silently editing a source change-ledger cell UNSEATS the audit — every
    # projection that referenced it is reported: the export's verification section
    # MUST surface the violation (the audit is the honest rebuildability
    # declaration, never a silent pass).
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    source = next(r for r in store.records()
                  if r.derivation_rule_id == memory.CHANGE_LEDGER_DERIVATION_RULE_ID)
    source.semantic_payload["cells_state"]["tls.version"] = "9.9"
    out = export(store, now_epoch=M + 10)
    assert out["verification"]["sources_clean"] is False
    assert out["verification"]["violations"] != ()
    assert any(source.observation_id in v
               for v in out["verification"]["violations"])