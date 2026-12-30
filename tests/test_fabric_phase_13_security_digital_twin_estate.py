"""Focused tests for the CAP-EXV-TWIN ESTATE-wide twin query surface
(Phase 13, P13-02 — DT-012).

P13-02 (``10_SECURITY_DIGITAL_TWIN_REQUIREMENTS.md`` DT-012 — "client-safe
estate view, per-asset dossier, coverage/drift views — ALL derivation-on-read";
roadmap ``06`` line 46 — LIVING SECURITY MODEL / SECURITY DIGITAL TWIN; WAVE-4
§7 lines 188-190) verifies the WHOLE-organization twin surfaces on top of the
P13-01 durable truth cells::

- **``twin_estate``** — client-safe, owner/tenant-gated roll-up of every
  canonical asset in the org's store: per (asset, question) coverage buckets
  (answered / current / stale / never), a cell drift/supersession map, and
  whole-estate aggregates — ALL re-derived at READ time from the durable truth
  cells (never a stale materialization, never a new projection write);
- **``twin_estate_asset``** — one asset's per-asset dossier: its client-safe
  truth cells re-projected with live status + freshness, plus coverage and
  never-uncovered accounting.

Carry-forward invariants the slice proves (consistent with P13-01):

- **Derivation-on-read (DT-012):** every coverage/status fact is recomputed
  from the SOURCE epoch vs ``now_epoch`` at read time — a cell captured fresh
  reads stale estate-wide once its envelope passes, WITHOUT any reprojection and
  WITHOUT writing or growing the durable store;
- **Owner/tenant gate (DT-008):** ``twin_estate`` / ``twin_estate_asset``
  return exactly ``None`` for a non-owner or other-org caller (404-no-oracle);
  an empty store or unknown asset measure zero (fail-closed, never fabricated);
- **Client-safe (DT-009):** internal canonical KEYS, durable ids, digests,
  session/execution refs and linkage ids never reach the estate/dossier —
  assets are identified by canonical NAME;
- **TAX-A5 (10 §1):** the whole-estate object and every dossier deny execution
  and fresh testing exactly like each cell; a roll-up is an aggregate of past
  observations, never a license for a new one; nothing renders as a finding;
- **Authority floor (P0-07/TRUTH-8):** the estate's reported weakest authority
  is the most conservative durable cell (aggregate, never a promotion, never
  ``observed``).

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


def seeded_store(*observations):
    """A durable org-memory store, one TESTED observation of Web-01 per entry."""
    store = org_store("acme")
    run_memory(store, list(observations) or [
        observation(M, source_ref="obs:1"),
    ])
    return store


def truth_cells(store):
    return sorted(
        (r for r in store.records()
         if r.derivation_rule_id == TWIN_TRUTH_CELL_DERIVATION_RULE_ID),
        key=lambda r: r.semantic_payload.get("observed_at_epoch", 0),
    )


def estate_cell_count(store) -> int:
    return sum(1 for r in store.records()
               if r.derivation_rule_id in (
                   TWIN_TRUTH_CELL_DERIVATION_RULE_ID,
                   TWIN_COVERAGE_DERIVATION_RULE_ID,
               ))


# ---------------------------------------------------------------------------
# A. Whole-estate roll-up (DT-012 derivation-on-read)
# ---------------------------------------------------------------------------


def test_estate_rolls_up_multiple_assets_with_coverage():
    store = seeded_store(
        observation(M, name="Web-01", source_ref="obs:w1"),
        observation(M, name="Web-02", source_ref="obs:w2"),
    )
    run_twin(store, Q)
    estate = twin.twin_estate(store, org_boundary="acme", now_epoch=M + 10)
    assert estate is not None
    assert estate["assets_projected"] == 2
    assert estate["assets_covered"] == 2
    assert estate["coverage_buckets"]["current"] == 4  # 2 assets x 2 questions
    assert estate["coverage_buckets"]["stale"] == 0
    assert estate["coverage_buckets"]["never"] == 0
    asset_names = {row["canonical_asset_name"]
                   for row in estate["assets"]}
    assert asset_names == {"web-01", "web-02"}
    assert all(row["cells"]["current"] == 2 for row in estate["assets"])
    assert estate["execution_authorization"] == "none"
    assert estate["fresh_testing"] is False


def test_estate_buckets_stale_superseded_and_never_questions():
    # one asset, one newer source round -> old cells superseded; plus a defined
    # question the store never answered -> bucketed NEVER (fail-closed honesty)
    store = seeded_store(observation(M, name="Web-01", source_ref="obs:1"))
    run_twin(store, Q, now_epoch=M + 10)
    run_memory(store, [observation(
        M + 100, name="Web-01",
        cells={"tls.version": "1.3", "tls.enabled": True},
        source_ref="obs:2",
    )])
    run_twin(store, Q, now_epoch=M + 500,
             execution_ref="exec:twin2", execution_attempt_id="at:twin2")
    questions = {**Q, "SQ-AS-X": ("kernel.version",)}
    estate = twin.twin_estate(store, org_boundary="acme", questions=questions,
                              now_epoch=M + 500)
    assert estate is not None
    # the SQ-CCD-001 / SQ-VER-001 cells now derive from the newer round -> the
    # OLD cells are superseded, the new ones current -> current == 4 total over
    # both rounds, superseded == 2, and the never-defined question buckets never
    assert estate["cell_status_buckets"]["superseded"] == 2
    assert estate["cell_status_buckets"]["current"] == 2
    assert estate["coverage_buckets"]["current"] == 2
    assert estate["coverage_buckets"]["never"] == 1
    row = next(a for a in estate["assets"]
               if a["canonical_asset_name"] == "web-01")
    never = [q for q in row["questions"] if q["state"] == "never"]
    assert [q["question_id"] for q in never] == ["SQ-AS-X"]
    assert never[0]["answered"] is False


def test_estate_derivation_on_read_recognizes_stale_without_reprojection():
    # A fresh-at-capture projection reads STALE estate-wide once its envelope
    # passes — recomputed at READ time, no new projection pass, zero durable
    # growth (DT-012; consistent with the P13-01 read-freshness guarantee).
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    before = estate_cell_count(store)
    late = M + 40 * 86400
    estate = twin.twin_estate(store, org_boundary="acme", now_epoch=late)
    assert estate["coverage_buckets"]["stale"] == 2
    assert estate["coverage_buckets"]["current"] == 0
    assert estate["cell_status_buckets"]["stale"] == 2   # live status includes expiry
    assert estate["cell_status_buckets"]["current"] == 0
    row = next(a for a in estate["assets"]
               if a["canonical_asset_name"] == "web-01")
    assert all(q["state"] == "stale" for q in row["questions"])
    assert estate_cell_count(store) == before          # read did not write
    assert store.integrity_conflicts() == ()


def test_estate_weakest_authority_rollup_never_promotes():
    # Web-01 observed from a declared hypothesis source, Web-02 from a declared
    # observed source (memory weakens it to derived): the estate's weakest
    # authority is the most conservative durable cell (hypothesis) — never a
    # promotion, never observed.
    store = seeded_store(
        observation(M, name="Web-01", source_ref="obs:w1",
                    source_authority="hypothesis"),
        observation(M, name="Web-02", source_ref="obs:w2",
                    source_authority="observed"),
    )
    run_twin(store, Q)
    estate = twin.twin_estate(store, org_boundary="acme", now_epoch=M + 10)
    by_name = {a["canonical_asset_name"]: a for a in estate["assets"]}
    assert {q["projection_authority"] for q in by_name["web-01"]["questions"]} \
        == {"hypothesis"}
    assert {q["projection_authority"] for q in by_name["web-02"]["questions"]} \
        == {"derived"}
    assert estate["weakest_projection_authority"] == "hypothesis"


def test_estate_max_assets_and_determinism():
    store = seeded_store(*[
        observation(M, name=f"Web-0{i}", source_ref=f"obs:{i}")
        for i in range(1, 4)
    ])
    run_twin(store, Q)
    bounded = twin.twin_estate(store, org_boundary="acme", max_assets=2,
                               now_epoch=M + 10)
    again = twin.twin_estate(store, org_boundary="acme", max_assets=2,
                             now_epoch=M + 10)
    assert bounded["assets_projected"] == 2
    assert [a["canonical_asset_name"] for a in bounded["assets"]] == \
        [a["canonical_asset_name"] for a in again["assets"]]
    assert bounded["assets_projected"] < len(
        [r for r in store.records()
         if r.derivation_rule_id == TWIN_TRUTH_CELL_DERIVATION_RULE_ID]) // 2


def test_estate_as_of_epoch_uses_now_epoch():
    store = seeded_store()
    run_twin(store, Q)
    estate = twin.twin_estate(store, org_boundary="acme", now_epoch=M + 999)
    assert estate["as_of_epoch"] == M + 999


# ---------------------------------------------------------------------------
# B. Client-safe + tenant gate (DT-009 / DT-008)
# ---------------------------------------------------------------------------


def test_estate_exposes_no_internal_fields():
    store = seeded_store(
        observation(M, name="Web-01", source_ref="obs:1"),
        observation(M, name="Web-02", source_ref="obs:2"),
    )
    run_twin(store, Q)
    estate = twin.twin_estate(store, org_boundary="acme", now_epoch=M + 10)
    for hidden in ("canonical_asset_key", "session_ref", "execution_ref",
                   "provider_id", "source_observation_id",
                   "source_ledger_digests", "derivation_rule_id",
                   "observation_id", "latest_truth_cell_id"):
        assert hidden not in estate
        for asset in estate["assets"]:
            assert hidden not in asset
            for q in asset["questions"]:
                assert hidden not in q


def test_estate_gate_404_no_oracle_and_empty_fail_closed():
    store = seeded_store()
    run_twin(store, Q)
    assert twin.twin_estate(store, org_boundary="acme",
                            principal="bob") is None
    assert twin.twin_estate(store, org_boundary="othercorp") is None
    empty = RecordStore(session_ref=memory.memory_session_ref("acme"),
                        store_path=_STORE_ROOT / "empty_acme.json")
    estate = twin.twin_estate(empty, org_boundary="acme", now_epoch=M + 10)
    assert estate is not None
    assert estate["assets_projected"] == 0
    assert estate["coverage_buckets"] == {
        "answered": 0, "current": 0, "stale": 0, "never": 0}
    assert estate["execution_authorization"] == "none"
    assert estate["fresh_testing"] is False


def test_estate_is_never_a_finding_or_consent():
    store = seeded_store()
    run_twin(store, Q)
    estate = twin.twin_estate(store, org_boundary="acme", now_epoch=M + 10)
    assert estate["execution_authorization"] == "none"
    assert estate["fresh_testing"] is False
    assert "never_a_finding" not in estate or estate.get("never_a_finding") in (
        True, None)
    assert estate["weakest_projection_authority"] != "observed"
    assert all(
        q["projection_authority"] != "observed"
        for a in estate["assets"] for q in a["questions"])


# ---------------------------------------------------------------------------
# C. Per-asset dossier
# ---------------------------------------------------------------------------


def test_estate_asset_dossier_single_asset():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    dossier = twin.twin_estate_asset(
        store, org_boundary="acme", canonical_asset_name="web-01",
        now_epoch=M + 10)
    assert dossier["asset_name"] == "Web-01"
    assert dossier["asset_type"] == "host"
    assert dossier["cells_total"] == 2
    assert dossier["cells"] == {"current": 2, "stale": 0, "superseded": 0}
    assert dossier["execution_authorization"] == "none"
    assert dossier["fresh_testing"] is False
    by_q = {c["question_id"]: c for c in dossier["twin_cells"]}
    assert set(by_q) == {"SQ-CCD-001", "SQ-VER-001"}
    assert by_q["SQ-CCD-001"]["cell_status"] == "current"
    assert by_q["SQ-CCD-001"]["truth_state"] == "present"
    assert "canonical_asset_key" not in by_q["SQ-CCD-001"]
    assert "source_ledger_digests" not in by_q["SQ-CCD-001"]


def test_estate_asset_dossier_reports_uncovered_and_superseded():
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    run_memory(store, [observation(
        M + 100, cells={"tls.version": "1.3", "tls.enabled": True},
        source_ref="obs:2",
    )])
    run_twin(store, Q, now_epoch=M + 500,
             execution_ref="exec:twin2", execution_attempt_id="at:twin2")
    questions = {**Q, "SQ-AS-X": ("kernel.version",)}
    dossier = twin.twin_estate_asset(
        store, org_boundary="acme", canonical_asset_name="web-01",
        questions=questions, now_epoch=M + 500)
    assert dossier["cells"]["superseded"] == 2
    assert dossier["cells"]["current"] == 2
    assert dossier["questions_never_uncovered"] == ("SQ-AS-X",)
    assert dossier["coverage"]["never_uncovered"] == 1
    assert "SQ-AS-X" not in {c["question_id"] for c in dossier["twin_cells"]}


def test_estate_asset_dossier_gate_unknown_and_empty():
    store = seeded_store()
    run_twin(store, Q)
    assert twin.twin_estate_asset(
        store, org_boundary="acme", canonical_asset_name="web-01",
        principal="bob") is None
    assert twin.twin_estate_asset(
        store, org_boundary="othercorp", canonical_asset_name="web-01") is None
    unknown = twin.twin_estate_asset(
        store, org_boundary="acme", canonical_asset_name="db-01",
        questions=Q, now_epoch=M + 10)
    assert unknown is not None
    assert unknown["cells_total"] == 0
    assert unknown["asset_name"] is None
    assert unknown["questions_never_uncovered"] == ("SQ-CCD-001", "SQ-VER-001")
    assert unknown["execution_authorization"] == "none"


def test_estate_matches_twin_coverage_reads():
    # the whole-estate per-question states agree exactly with the per-question
    # twin_coverage pairs on the same store/instant (single source of truth for
    # the read semantics).
    store = seeded_store()
    run_twin(store, Q, now_epoch=M + 10)
    run_memory(store, [observation(
        M + 100, cells={"tls.version": "1.3", "tls.enabled": True},
        source_ref="obs:2",
    )])
    run_twin(store, Q, now_epoch=M + 500,
             execution_ref="exec:twin2", execution_attempt_id="at:twin2")
    estate = twin.twin_estate(store, org_boundary="acme",
                              questions=Q, now_epoch=M + 500)
    cov = twin.twin_coverage(store, org_boundary="acme", questions=Q,
                             now_epoch=M + 500)
    estate_by_q = {
        q["question_id"]: q["state"]
        for a in estate["assets"] for q in a["questions"]
    }
    cov_by_q = {e["question_id"]: e["state"] for e in cov}
    assert estate_by_q == cov_by_q